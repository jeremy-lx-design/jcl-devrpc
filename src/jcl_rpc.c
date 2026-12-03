/*
 * jcl-devrpc device side: JSON RPC over a GATT write characteristic (rx) and
 * a notify characteristic (tx), and over signed MQTT messages.
 *
 * No heap: requests are assembled into a fixed pool of slots that are handed
 * to the RPC task by index; responses are built in one static buffer.
 */
#include "jcl_rpc.h"
#include "jcl_status.h"

#include <stdio.h>
#include <sys/time.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "jcl_json.h"
#include "mbedtls/sha256.h"
#include "jcl_no_heap.h"

#if defined(__has_include)
#if __has_include("jcl_config.h") /* the project's overrides */
#include "jcl_config.h"
#endif
#endif

static const char *TAG = "cfgsvc";

#define MAX_CONN   CONFIG_BT_NIMBLE_MAX_CONNECTIONS
#define NONCE_LEN  JCL_RPC_NONCE_LEN
#define MAX_REQ    JCL_RPC_MAX_REQ
#define MAX_RESP   JCL_RPC_MAX_RESP
#define MAX_TABLES 8
#define NUM_SLOTS  (MAX_CONN + 1) /* one assembling per connection + one in flight */
#define MAX_TOKENS 96
/* bytes; ~2.1 KB measured peak (wifi.scan, config.set) */
#ifndef JCL_RPC_STACK
#define JCL_RPC_STACK 4096
#endif

#define ERR_PARSE       JCL_RPC_ERR_PARSE
#define ERR_METHOD      JCL_RPC_ERR_METHOD
#define ERR_AUTH        JCL_RPC_ERR_AUTH
#define ERR_PARAM       JCL_RPC_ERR_PARAM
#define ERR_STATE       JCL_RPC_ERR_STATE
#define ERR_INTERNAL    JCL_RPC_ERR_INTERNAL

/* conn_state_t.flags */
#define CONN_F_USED     (1u << 0)
#define CONN_F_AUTHED   (1u << 1) /* answered our nonce challenge     */
#define CONN_F_OVERFLOW (1u << 2) /* current request is being dropped */

typedef struct {
    uint16_t conn;
    uint8_t  flags; /* CONN_F_* */
    int8_t   slot;  /* request slot being assembled, -1 if none */
    uint16_t len;
    uint8_t  nonce[NONCE_LEN];
} conn_state_t;

static inline bool conn_has(const conn_state_t *c, uint8_t f) { return c->flags & f; }
static inline void conn_put(conn_state_t *c, uint8_t f, bool on) {
    if (on) c->flags |= f;
    else c->flags &= (uint8_t)~f;
}

typedef struct {
    uint16_t conn;
    uint8_t  slot;
    uint16_t len;
} rpc_job_t;

static const jcl_rpc_cfg_t    *s_cfg;
static ble_uuid128_t           UUID_SVC, UUID_RX, UUID_TX; /* from s_cfg */
static const jcl_rpc_method_t *s_tables[MAX_TABLES];
static int                     s_table_len[MAX_TABLES];
static int                     s_n_tables;

static uint16_t                s_tx_handle;
static conn_state_t            s_conns[MAX_CONN];

static SemaphoreHandle_t       s_lock;
static StaticSemaphore_t       s_lock_buf;

static char                    s_slots[NUM_SLOTS][MAX_REQ + 1];
static QueueHandle_t           s_free; /* uint8_t slot indices */
static StaticQueue_t           s_free_q;
static uint8_t                 s_free_storage[NUM_SLOTS];

static QueueHandle_t           s_jobs;
static StaticQueue_t           s_jobs_q;
static uint8_t                 s_jobs_storage[NUM_SLOTS * sizeof(rpc_job_t)];

/* Owned by the RPC task. */
static char                    s_resp[MAX_RESP];
static jsmntok_t               s_toks[MAX_TOKENS];
static StackType_t             s_stack[JCL_RPC_STACK];
static StaticTask_t            s_task;

/* MQTT transport (RPC task only) */
#define CONN_MQTT JCL_RPC_CONN_MQTT
static uint64_t           s_last_ts; /* replay protection */

static esp_timer_handle_t s_restart_timer;
static volatile bool      s_restart_factory;

/* ------------------------------------------------------------------ */
/* Connection state                                                    */

static conn_state_t      *find_conn(uint16_t conn) {
    for (int i = 0; i < MAX_CONN; i++) {
        if (conn_has(&s_conns[i], CONN_F_USED) && s_conns[i].conn == conn) {
            return &s_conns[i];
        }
    }
    return NULL;
}

/* BLE_LINK / AUTHED from the connection table; caller holds s_lock. */
static void update_link_status(void) {
    bool link = false, authed = false;
    for (int i = 0; i < MAX_CONN; i++) {
        link |= conn_has(&s_conns[i], CONN_F_USED);
        authed |= (s_conns[i].flags & (CONN_F_USED | CONN_F_AUTHED)) == (CONN_F_USED | CONN_F_AUTHED);
    }
    jcl_status_put(JCL_ST_BLE_LINK, link);
    jcl_status_put(JCL_ST_AUTHED, authed);
}

static void release_slot(int slot) {
    uint8_t s = (uint8_t)slot;
    xQueueSend(s_free, &s, 0);
}

void jcl_rpc_on_connect(uint16_t conn) {
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_CONN; i++) {
        if (!conn_has(&s_conns[i], CONN_F_USED)) {
            conn_state_t *c = &s_conns[i];
            c->conn         = conn;
            c->flags        = CONN_F_USED;
            c->slot         = -1;
            c->len          = 0;

            esp_fill_random(c->nonce, NONCE_LEN);
            break;
        }
    }
    update_link_status();
    xSemaphoreGive(s_lock);
}

void jcl_rpc_on_disconnect(uint16_t conn) {
    xSemaphoreTake(s_lock, portMAX_DELAY);
    conn_state_t *c = find_conn(conn);
    if (c) {
        if (c->slot >= 0) {
            release_slot(c->slot);
        }
        c->flags = 0;
    }
    update_link_status();
    xSemaphoreGive(s_lock);
}

/* ------------------------------------------------------------------ */
/* GATT                                                                */

/* Frame straight from the mbuf into the connection's slot. */
static int on_rx(uint16_t conn, const struct os_mbuf *om, uint16_t len) {
    uint8_t hdr;
    if (len < 1 || os_mbuf_copydata(om, 0, 1, &hdr) != 0) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    len--;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    conn_state_t *c = find_conn(conn);
    if (!c) {
        xSemaphoreGive(s_lock);
        return 0;
    }
    if ((hdr & JCL_RPC_FRAME_SEQ_MASK) == 0) {
        /* First frame of a message: (re)start assembly. */
        c->len = 0;
        conn_put(c, CONN_F_OVERFLOW, false);
        if (c->slot < 0) {
            uint8_t s;
            if (xQueueReceive(s_free, &s, 0) == pdTRUE) {
                c->slot = (int8_t)s;
            }
        }
    }
    if (c->slot < 0 || c->len + len > MAX_REQ) {
        conn_put(c, CONN_F_OVERFLOW, true);
    } else {
        os_mbuf_copydata(om, 1, len, s_slots[c->slot] + c->len);
        c->len += len;
    }
    if (hdr & JCL_RPC_FRAME_FINAL) {
        if (!conn_has(c, CONN_F_OVERFLOW)) {
            s_slots[c->slot][c->len] = '\0';
            rpc_job_t job            = {.conn = conn, .slot = (uint8_t)c->slot, .len = (uint16_t)c->len};
            /* Can't fail: the queue holds as many jobs as there are slots. */
            xQueueSend(s_jobs, &job, 0);
            c->slot = -1;
        } else {
            ESP_LOGW(TAG, "request dropped (too large or busy)");
        }
        c->len = 0;
        conn_put(c, CONN_F_OVERFLOW, false);
    }
    xSemaphoreGive(s_lock);
    return 0;
}

static int gatt_access(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg) {
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    uint16_t len = OS_MBUF_PKTLEN(ctxt->om);
    if (len > BLE_ATT_MTU_MAX) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    return on_rx(conn, ctxt->om, len);
}

static const struct ble_gatt_svc_def s_svcs[] = {
    {
     .type = BLE_GATT_SVC_TYPE_PRIMARY,
     .uuid = &UUID_SVC.u,
     .characteristics =
            (const struct ble_gatt_chr_def[]){
                {
                    .uuid      = &UUID_RX.u,
                    .access_cb = gatt_access,
                    .flags     = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
                },
                {
                    .uuid       = &UUID_TX.u,
                    .access_cb  = gatt_access,
                    .flags      = BLE_GATT_CHR_F_NOTIFY,
                    .val_handle = &s_tx_handle,
                },
                {0},
            }, },
    {0},
};

static void restart_cb(void *arg);

void        jcl_rpc_init(const jcl_rpc_cfg_t *cfg) {
    s_cfg           = cfg;
    UUID_SVC.u.type = UUID_RX.u.type = UUID_TX.u.type = BLE_UUID_TYPE_128;
    memcpy(UUID_SVC.value, cfg->svc_uuid, 16);
    memcpy(UUID_RX.value, cfg->rx_uuid, 16);
    memcpy(UUID_TX.value, cfg->tx_uuid, 16);
    s_lock = xSemaphoreCreateMutexStatic(&s_lock_buf);
    s_free = xQueueCreateStatic(NUM_SLOTS, sizeof(uint8_t), s_free_storage, &s_free_q);
    s_jobs = xQueueCreateStatic(NUM_SLOTS, sizeof(rpc_job_t), s_jobs_storage, &s_jobs_q);
    for (int i = 0; i < NUM_SLOTS; i++) {
        release_slot(i);
    }
    esp_timer_create_args_t ta = {.callback = restart_cb, .name = "restart"};
    ESP_ERROR_CHECK(esp_timer_create(&ta, &s_restart_timer));
}

void jcl_rpc_gatt_register(void) {
    ESP_ERROR_CHECK(ble_gatts_count_cfg(s_svcs));
    ESP_ERROR_CHECK(ble_gatts_add_svcs(s_svcs));
}

void jcl_rpc_register(const jcl_rpc_method_t *methods, int n) {
    if (s_n_tables < MAX_TABLES) {
        s_tables[s_n_tables]    = methods;
        s_table_len[s_n_tables] = n;
        s_n_tables++;
    }
}

/* Send one message as notification frames sized to the connection MTU. */
static void send_message(uint16_t conn, const char *msg, size_t total) {
    uint16_t mtu = ble_att_mtu(conn);
    if (mtu < 23) {
        return;                                  /* gone */
    }
    size_t  chunk = JCL_RPC_FRAME_SIZE(mtu) - 1; /* minus our frame header */
    size_t  off   = 0;
    uint8_t seq   = 0;

    do {
        size_t  n     = total - off < chunk ? total - off : chunk;
        bool    final = off + n >= total;
        uint8_t hdr   = (seq & JCL_RPC_FRAME_SEQ_MASK) | (final ? JCL_RPC_FRAME_FINAL : 0);

        int     rc;
        int     tries = 0;
        do {
            /* mbufs come from NimBLE's preallocated pool, not the heap. */
            struct os_mbuf *om = ble_hs_mbuf_att_pkt();
            if (om && (os_mbuf_append(om, &hdr, 1) || os_mbuf_append(om, msg + off, n))) {
                os_mbuf_free_chain(om);
                om = NULL;
            }
            rc = om ? ble_gatts_notify_custom(conn, s_tx_handle, om) : BLE_HS_ENOMEM;
            if (rc == BLE_HS_ENOMEM) {
                vTaskDelay(pdMS_TO_TICKS(10)); /* pool empty, let the stack drain */
            }
        } while (rc == BLE_HS_ENOMEM && ++tries < 50);
        if (rc != 0) {
            ESP_LOGW(TAG, "notify failed rc=%d", rc);
            return;
        }
        off += n;
        seq++;
    } while (off < total);
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool jcl_rpc_from_hex(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2 * n) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

/* Constant-time compare. */
static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        d |= a[i] ^ b[i];
    }
    return d == 0;
}

/* HMAC-SHA256 with stack contexts (mbedtls_md_setup would allocate). key <= 64 B. */
static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t                k[64] = {0};
    uint8_t                pad[64];
    uint8_t                inner[32];
    mbedtls_sha256_context ctx;

    memcpy(k, key, klen);

    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, pad, 64);
    mbedtls_sha256_update(&ctx, msg, mlen);
    mbedtls_sha256_finish(&ctx, inner);

    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, pad, 64);
    mbedtls_sha256_update(&ctx, inner, 32);
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);

    memset(k, 0, sizeof(k));
    memset(pad, 0, sizeof(pad));
}

bool jcl_rpc_sign(const char *msg, size_t len, uint8_t mac[32]) {
    if (!s_cfg || !s_cfg->adopted()) return false;
    hmac_sha256(s_cfg->key(), JCL_RPC_KEY_LEN, (const uint8_t *)msg, len, mac);
    return true;
}

bool jcl_rpc_get_int(const jr_t *r, int p, const char *key, int32_t lo, int32_t hi, int32_t *out, bool *bad) {
    int i = jr_find(r, p, key);
    if (i < 0) {
        return false;
    }
    int32_t v;
    if (!jr_int(r, i, &v) || v < lo || v > hi) {
        *bad = true;
        return false;
    }
    *out = v;
    return true;
}

/* ------------------------------------------------------------------ */
/* Methods. Each writes its result fields into w, or sets ctx->err.    */

typedef jcl_rpc_ctx_t rpc_ctx_t;

#define FAIL(code, msg) JCL_RPC_FAIL(ctx, code, msg)

static bool m_info(rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w) {
    if (s_cfg->info) s_cfg->info(w);
    jw_kbool(w, "adopted", s_cfg->adopted());
    jw_kstr(w, "system_id", s_cfg->system_id());
    jw_key(w, "nonce");
    jw_hex(w, ctx->nonce, NONCE_LEN);
    jw_kbool(w, "authed", ctx->authed);
    jw_kint(w, "st", jcl_status());
    return true;
}

static void set_authed(uint16_t conn) {
    xSemaphoreTake(s_lock, portMAX_DELAY);
    conn_state_t *c = find_conn(conn);
    if (c) {
        conn_put(c, CONN_F_AUTHED, true);
    }
    update_link_status();
    xSemaphoreGive(s_lock);
}

static bool m_adopt(rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w) {
    if (s_cfg->adopted()) {
        FAIL(ERR_STATE, "already adopted");
    }
    char    system_id[17];
    uint8_t key[JCL_RPC_KEY_LEN];
    char    key_hex[2 * JCL_RPC_KEY_LEN + 1];
    if (!jr_str(r, jr_find(r, p, "system_id"), system_id, sizeof(system_id)) || !system_id[0] ||
        !jr_str(r, jr_find(r, p, "key"), key_hex, sizeof(key_hex))) {
        FAIL(ERR_PARAM, "system_id and key required");
    }
    for (const char *s = system_id; *s; s++) {
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'z') || *s == '-')) {
            FAIL(ERR_PARAM, "system_id: [0-9a-z-] only");
        }
    }
    if (!jcl_rpc_from_hex(key_hex, key, JCL_RPC_KEY_LEN)) {
        FAIL(ERR_PARAM, "key: 64 hex chars");
    }
    bool reboot = false;
    if (!s_cfg->adopt(system_id, key, &reboot)) {
        FAIL(ERR_INTERNAL, "save failed");
    }
    memset(key, 0, sizeof(key));
    ESP_LOGI(TAG, "adopted into system %s", system_id);
    set_authed(ctx->conn);
    ctx->reboot = reboot;
    jw_kbool(w, "reboot", ctx->reboot);
    return true;
}

static bool m_auth(rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w) {
    if (!s_cfg->adopted()) {
        FAIL(ERR_STATE, "not adopted");
    }
    char    mac_hex[65];
    uint8_t got[32];
    if (!jr_str(r, jr_find(r, p, "mac"), mac_hex, sizeof(mac_hex)) || !jcl_rpc_from_hex(mac_hex, got, sizeof(got))) {
        FAIL(ERR_PARAM, "mac: 64 hex chars");
    }
    uint8_t want[32];
    hmac_sha256(s_cfg->key(), JCL_RPC_KEY_LEN, ctx->nonce, NONCE_LEN, want);
    if (!ct_equal(got, want, sizeof(want))) {
        FAIL(ERR_AUTH, "bad mac");
    }
    set_authed(ctx->conn);
    return true;
}

static bool m_identify(rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w) {
    int32_t secs = 5;
    bool    bad  = false;
    jcl_rpc_get_int(r, p, "seconds", 0, 120, &secs, &bad);
    if (bad) {
        FAIL(ERR_PARAM, "seconds: 0..120");
    }
    if (s_cfg->identify) s_cfg->identify((int)secs);
    return true;
}

static bool m_reboot(rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w) {
    ctx->reboot = true;
    return true;
}

static bool m_factory_reset(rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w) {
    ctx->factory = true;
    ctx->reboot  = true;
    return true;
}

typedef jcl_rpc_method_t method_t;

static const method_t    s_methods[] = {
    {"info",          false, m_info         },
    {"adopt",         false, m_adopt        },
    {"auth",          false, m_auth         },
    {"identify",      false, m_identify     },
    {"reboot",        true,  m_reboot       },
    {"factory_reset", true,  m_factory_reset},
};

/* ------------------------------------------------------------------ */
/* Worker                                                              */

static void restart_cb(void *arg) {
    if (s_restart_factory && s_cfg->factory_reset) {
        s_cfg->factory_reset();
    }
    esp_restart();
}

static bool time_valid(uint64_t *now_ms) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    *now_ms = (uint64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
    return tv.tv_sec > 1700000000;
}

/*
 * MQTT envelope: {"msg":"<request JSON>","mac":"<hex HMAC-SHA256(key, msg)>"}.
 * The request is unescaped in place, at the start of the envelope's own
 * buffer (unescaping only shrinks, so writes never overtake reads; "mac" is
 * read first). Unauthenticated messages are dropped silently.
 */
static bool open_envelope(char *env, size_t len, size_t *out_len) {
    jr_t    r;
    char    mac_hex[65];
    uint8_t got[32], want[32];
    if (!s_cfg->adopted() || !jr_parse(&r, env, len, s_toks, MAX_TOKENS) || !jr_is_obj(&r, 0) ||
        !jr_str(&r, jr_find(&r, 0, "mac"), mac_hex, sizeof(mac_hex)) || !jcl_rpc_from_hex(mac_hex, got, 32) ||
        !jr_str(&r, jr_find(&r, 0, "msg"), env, len + 1)) {
        ESP_LOGW(TAG, "mqtt rpc: malformed envelope");
        return false;
    }
    *out_len = strlen(env);
    hmac_sha256(s_cfg->key(), JCL_RPC_KEY_LEN, (const uint8_t *)env, *out_len, want);
    if (!ct_equal(got, want, 32)) {
        ESP_LOGW(TAG, "mqtt rpc: bad signature");
        return false;
    }
    return true;
}

static void handle(uint16_t conn, char *msg, size_t len) {
    rpc_ctx_t ctx = {0};

    if (conn == CONN_MQTT) {
        if (!open_envelope(msg, len, &len)) {
            return;
        }
        ctx.conn   = CONN_MQTT;
        ctx.authed = true; /* signed with the system key */
    } else {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        conn_state_t *cs    = find_conn(conn);
        bool          alive = cs != NULL;
        if (alive) {
            ctx.conn   = cs->conn;
            ctx.authed = conn_has(cs, CONN_F_AUTHED);
            memcpy(ctx.nonce, cs->nonce, NONCE_LEN);
        }
        xSemaphoreGive(s_lock);
        if (!alive) {
            return;
        }
    }

    jr_t            r;
    int32_t         id    = -1;
    int             p     = -1;
    char            m[24] = "";
    const method_t *meth  = NULL;

    if (!jr_parse(&r, msg, len, s_toks, MAX_TOKENS) || !jr_is_obj(&r, 0) ||
        !jr_str(&r, jr_find(&r, 0, "m"), m, sizeof(m))) {
        ctx.err    = ERR_PARSE;
        ctx.errmsg = "bad request";
    } else {
        jr_int(&r, jr_find(&r, 0, "id"), &id);
        p = jr_find(&r, 0, "p");
        if (conn == CONN_MQTT) {
            /* Replay protection: strictly increasing timestamps, and close to
             * our clock once SNTP has set it. */
            uint64_t ts    = 0, now;
            bool     clock = time_valid(&now);
            if (!jr_u64(&r, jr_find(&r, 0, "ts"), &ts) || ts <= s_last_ts ||
                (clock && (ts + JCL_RPC_TS_WINDOW_MS < now || ts > now + JCL_RPC_TS_WINDOW_MS))) {
                ESP_LOGW(TAG, "mqtt rpc: stale or replayed request");
                return;
            }
            s_last_ts = ts;
        }
        /* Built in methods (t -1) first, then the registered tables. */
        for (int t = -1; t < s_n_tables && !meth; t++) {
            const method_t *tab = t < 0 ? s_methods : s_tables[t];
            int             n   = t < 0 ? (int)(sizeof(s_methods) / sizeof(s_methods[0])) : s_table_len[t];
            for (int i = 0; i < n && !meth; i++) {
                if (strcmp(tab[i].name, m) == 0) meth = &tab[i];
            }
        }
        if (!meth) {
            ctx.err    = ERR_METHOD;
            ctx.errmsg = "unknown method";
        } else if (meth->needs_auth && !ctx.authed) {
            ctx.err    = ERR_AUTH;
            ctx.errmsg = s_cfg->adopted() ? "auth required" : "not adopted";
        }
    }

    jw_t w;
    jw_init(&w, s_resp, sizeof(s_resp));
    jw_obj(&w);
    if (id >= 0) {
        jw_kint(&w, "id", id);
    }
    jw_t mark = w; /* rewind point if the method fails */

    bool ok   = false;
    if (meth && !ctx.err) {
        ESP_LOGI(TAG, "rpc %s", meth->name);
        jw_key(&w, "r");
        jw_obj(&w);
        ok = meth->fn(&ctx, &r, p, &w);
        jw_obj_end(&w);
        if (ok && jw_failed(&w)) {
            ok         = false;
            ctx.err    = ERR_INTERNAL;
            ctx.errmsg = "response too large";
        }
    }
    if (!ok) {
        w = mark;
        jw_key(&w, "e");
        jw_obj(&w);
        jw_kint(&w, "code", ctx.err ? ctx.err : ERR_INTERNAL);
        jw_kstr(&w, "msg", ctx.errmsg ? ctx.errmsg : "error");
        jw_obj_end(&w);
    }
    jw_obj_end(&w);

    if (!jw_failed(&w)) {
        if (conn == CONN_MQTT) {
            if (s_cfg->send_mqtt) s_cfg->send_mqtt(s_resp, w.len);
        } else {
            send_message(conn, s_resp, w.len);
        }
    }
    if (ok && ctx.reboot) {
        s_restart_factory = ctx.factory;
        /* Give the response time to go out. */
        esp_timer_start_once(s_restart_timer, 500 * 1000);
    }
}

static void rpc_task(void *arg) {
    rpc_job_t job;
    for (;;) {
        if (xQueueReceive(s_jobs, &job, portMAX_DELAY) == pdTRUE) {
            handle(job.conn, s_slots[job.slot], job.len);
            release_slot(job.slot);
        }
    }
}

bool jcl_rpc_submit_mqtt(const char *data, size_t len) {
    if (len > MAX_REQ) {
        return false;
    }
    uint8_t slot;
    if (xQueueReceive(s_free, &slot, 0) != pdTRUE) {
        return false; /* busy */
    }
    memcpy(s_slots[slot], data, len);
    s_slots[slot][len] = '\0';
    rpc_job_t job      = {.conn = CONN_MQTT, .slot = slot, .len = (uint16_t)len};
    xQueueSend(s_jobs, &job, 0);
    return true;
}

void jcl_rpc_start(void) {
    /* wifi.scan blocks for a few seconds; this task absorbs it. */
    xTaskCreateStatic(rpc_task, "rpc", JCL_RPC_STACK, NULL, 4, s_stack, &s_task);
}
