/*
 * jcl-devrpc, device side (ESP-IDF + NimBLE): JSON RPC over a GATT service
 * and signed MQTT messages, with adoption into a "system" (id + 32-byte key)
 * and HMAC challenge authentication.
 *
 * Built in methods: info, adopt, auth, identify, reboot, factory_reset.
 * Everything else is registered by its owner (settings, OTA, Wi-Fi, the app).
 * No heap after init: requests go through a fixed pool of slots, responses
 * are built in one static buffer.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "jcl_json.h"
#include "jcl_rpc_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JCL_RPC_NONCE_LEN 16
#define JCL_RPC_KEY_LEN   32
#define JCL_RPC_CONN_MQTT 0xffff

typedef struct {
    uint16_t    conn; /* BLE connection handle, or JCL_RPC_CONN_MQTT */
    bool        authed;
    uint8_t     nonce[JCL_RPC_NONCE_LEN];
    int         err;
    const char *errmsg;
    bool        reboot;  /* restart after the response is sent */
    bool        factory; /* ... after a factory reset */
} jcl_rpc_ctx_t;

#define JCL_RPC_FAIL(ctx, code, msg) \
    do {                             \
        (ctx)->err    = (code);      \
        (ctx)->errmsg = (msg);       \
        return false;                \
    } while (0)

/* Write result fields into w, or JCL_RPC_FAIL. p = params token (-1 if none). */
typedef bool (*jcl_rpc_fn)(jcl_rpc_ctx_t *ctx, const jr_t *r, int p, jw_t *w);

typedef struct {
    const char *name;
    bool        needs_auth;
    jcl_rpc_fn  fn;
} jcl_rpc_method_t;

typedef struct {
    /* GATT service: 128-bit UUIDs, little endian (BLE_UUID128_INIT order) */
    uint8_t svc_uuid[16], rx_uuid[16], tx_uuid[16];

    /* adoption state, persisted by the application */
    bool (*adopted)(void);
    const char *(*system_id)(void);
    const uint8_t *(*key)(void); /* JCL_RPC_KEY_LEN bytes */
    /* Persist a new adoption. *reboot: restart after responding. False on failure. */
    bool (*adopt)(const char *system_id, const uint8_t key[JCL_RPC_KEY_LEN], bool *reboot);

    void (*info)(jw_t *w);                           /* app fields at the start of "info" */
    void (*identify)(int seconds);
    void (*factory_reset)(void);                     /* erase stored state (the restart follows) */
    void (*send_mqtt)(const char *json, size_t len); /* responses to MQTT requests */
} jcl_rpc_cfg_t;

/* Once at boot, before the BLE host starts. cfg must stay valid. */
void jcl_rpc_init(const jcl_rpc_cfg_t *cfg);

/* Register the GATT service (from the NimBLE host init, before sync). */
void jcl_rpc_gatt_register(void);

/* Start the RPC task. */
void jcl_rpc_start(void);

/* Add methods (the table must stay valid). Up to 8 tables. */
void jcl_rpc_register(const jcl_rpc_method_t *methods, int n);

/* Connection lifecycle, from the GAP event handler. */
void jcl_rpc_on_connect(uint16_t conn);
void jcl_rpc_on_disconnect(uint16_t conn);

/* Queue a signed envelope received over MQTT. False if busy / too large. */
bool jcl_rpc_submit_mqtt(const char *data, size_t len);

/*
 * Sign a request for another device of the same system (MQTT envelope "mac"):
 * HMAC-SHA256(system key, msg). False if not adopted.
 */
bool jcl_rpc_sign(const char *msg, size_t len, uint8_t mac[32]);

/* Helpers for methods. */
bool jcl_rpc_from_hex(const char *s, uint8_t *out, size_t n);
bool jcl_rpc_get_int(const jr_t *r, int p, const char *key, int32_t lo, int32_t hi, int32_t *out, bool *bad);

#ifdef __cplusplus
}
#endif
