/*
 * jcl-devrpc, host side (desktop, portable C + cJSON): building signed
 * requests for devices reached over MQTT. BLE framing constants are in
 * jcl_rpc_proto.h; SHA-256 / HMAC in jcl_sha256.h.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "jcl_rpc_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Wall clock, ms since the epoch. */
uint64_t jcl_epoch_ms(void);

/* Lowercase hex of n bytes into out (2n + 1 chars). */
void     jcl_hex(const uint8_t *in, size_t n, char *out);

/*
 * Signed request for <topic>/cmd:
 *   {"msg":"{\"id\":..,\"m\":..,\"p\":..,\"ts\":..}","mac":"<HMAC-SHA256(key, msg)>"}
 * ts is strictly increasing per sender (*last_ts). Takes ownership of params.
 * Returns a cJSON_malloc'd string (cJSON_free it).
 */
char    *jcl_rpc_envelope(const uint8_t *key, size_t key_len, int id, const char *method, cJSON *params,
                          uint64_t *last_ts);

#ifdef __cplusplus
}
#endif
