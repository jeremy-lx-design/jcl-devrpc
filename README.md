# jcl-devrpc

Device management RPC: JSON over a BLE GATT service and signed MQTT messages, with adoption and HMAC authentication.

Device side (ESP-IDF + NimBLE): GATT RX/TX characteristics with framing for any MTU, a fixed pool of request slots (no heap after init), adoption into a system (id + 32-byte key), HMAC-SHA256 challenge auth over BLE, signed MQTT envelopes with replay protection (and `jcl_rpc_sign` to send them to other devices of the system), built-in methods (info, adopt, auth, identify, reboot, factory_reset) and a registration API for the rest. Host side (portable C + cJSON): signed envelope builder and SHA-256 / HMAC. `jcl_rpc_proto.h` is the wire protocol both sides share.

Part of the jcl libraries (category: Device management). Used by [ble-tracking](https://github.com/jeremy-lx-design/ble-tracking).

## API

- `jcl_rpc_proto.h`
- `jcl_rpc.h (device)`
- `jcl_rpc_host.h, jcl_sha256.h (host)`

## Dependencies

- [jcl-json](https://github.com/jeremy-lx-design/jcl-json), [jcl-esp-base](https://github.com/jeremy-lx-design/jcl-esp-base) (device)
- ESP-IDF bt / mbedtls (device); cJSON (host)

jcl libraries don't include their dependencies as submodules: the project
using them adds every jcl library it needs, once, side by side.

## Use

```
git submodule add https://github.com/jeremy-lx-design/jcl-devrpc libs/jcl-devrpc
```

ESP-IDF: add the folder to `EXTRA_COMPONENT_DIRS` in your project's CMakeLists.txt and
`REQUIRES jcl-devrpc` in your component.

CMake (desktop): `add_subdirectory(libs/jcl-devrpc)` after its dependencies, then link `jcl_devrpc_host`.

Build-time sizes (`JCL_RPC_STACK` (device side)) have defaults in the headers. To change them, put
a `jcl_config.h` on your include path; every jcl header reads it first. ESP-IDF:
`idf_build_set_property(INCLUDE_DIRECTORIES <dir> APPEND)` before `project()`.

## License

MIT, see LICENSE.
