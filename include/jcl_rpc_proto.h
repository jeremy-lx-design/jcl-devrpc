/*
 * jcl-devrpc wire protocol, shared by devices and hosts (see docs/protocol.md).
 *
 * BLE: requests are written to an RX characteristic and responses notified on
 * a TX characteristic, as frames: byte 0 = [final:1][seq:7], then a payload
 * chunk. MQTT: signed envelope {"msg":"<request>","mac":"<HMAC-SHA256>"}.
 * Messages: {"id":N,"m":"method","p":{...}[,"ts":ms]} -> {"id":N,"r":{...}}
 * or {"id":N,"e":{"code":C,"msg":"..."}}.
 */
#ifndef JCL_RPC_PROTO_H
#define JCL_RPC_PROTO_H

#define JCL_RPC_FRAME_FINAL     0x80
#define JCL_RPC_FRAME_SEQ_MASK  0x7f
/* An attribute value is at most 512 bytes (Core spec), whatever the MTU. */
#define JCL_RPC_FRAME_MAX       512
/* Frame size (header + payload) for a negotiated ATT MTU. */
#define JCL_RPC_FRAME_SIZE(mtu) ((mtu) - 3 < JCL_RPC_FRAME_MAX ? (mtu) - 3 : JCL_RPC_FRAME_MAX)
#define JCL_RPC_MAX_REQ         1536 /* host -> device message (incl. MQTT envelope) */
#define JCL_RPC_MAX_RESP        2048 /* device -> host message */

/* Signed MQTT requests: ts strictly increasing, within this of the device clock. */
#define JCL_RPC_TS_WINDOW_MS    300000

enum jcl_rpc_err {
    JCL_RPC_ERR_PARSE    = 1,
    JCL_RPC_ERR_METHOD   = 2,
    JCL_RPC_ERR_AUTH     = 3,
    JCL_RPC_ERR_PARAM    = 4,
    JCL_RPC_ERR_STATE    = 5,
    JCL_RPC_ERR_INTERNAL = 6,
    JCL_RPC_ERR_BUSY     = 7,
};

#endif
