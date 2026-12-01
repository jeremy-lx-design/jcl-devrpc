#include "jcl_rpc_host.h"

#include <string.h>
#include <time.h>

#include "jcl_sha256.h"

uint64_t jcl_epoch_ms(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)(ts.tv_nsec / 1000000);
}

void jcl_hex(const uint8_t *in, size_t n, char *out) {
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xf];
    }
    out[2 * n] = '\0';
}

char *jcl_rpc_envelope(const uint8_t *key, size_t key_len, int id, const char *method, cJSON *params,
                       uint64_t *last_ts) {
    uint64_t ts = jcl_epoch_ms();
    if (ts <= *last_ts) ts = *last_ts + 1;
    *last_ts   = ts;

    cJSON *req = cJSON_CreateObject();
    cJSON_AddNumberToObject(req, "id", id);
    cJSON_AddStringToObject(req, "m", method);
    cJSON_AddItemToObject(req, "p", params ? params : cJSON_CreateObject());
    cJSON_AddNumberToObject(req, "ts", (double)ts);
    char *msg = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);

    uint8_t mac[32];
    char    mac_hex[65];
    jcl_hmac_sha256(key, key_len, (const uint8_t *)msg, strlen(msg), mac);
    jcl_hex(mac, 32, mac_hex);

    cJSON *env = cJSON_CreateObject();
    cJSON_AddStringToObject(env, "msg", msg);
    cJSON_AddStringToObject(env, "mac", mac_hex);
    char *out = cJSON_PrintUnformatted(env);
    cJSON_Delete(env);
    cJSON_free(msg);
    return out;
}
