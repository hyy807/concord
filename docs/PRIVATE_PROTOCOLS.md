# Private protocol support (FlClash Concord core)

Ported from the mihomo `FlClash-mogai` branch (`docs/PRIVATE_PROTOCOLS.md`).
X365 keeps its existing implementation. Config keys are the same as on the Go
core; underscore spellings fold to hyphenated ones (`private_auth` =
`private-auth`, `platform_marker` = `platform-marker`, `fake_net.tcp` =
`fake-net.tcp`).

| Protocol | `type` | Notes |
| --- | --- | --- |
| EFAN X365 | `vless` + `x365: true` | `"X365"` request framing, 5-byte reply head, auth JSON headers |
| Heysocks (XStream) | `heysocks` (`heysocks-xhttp`, `xstream`, `xhttp`, `just4test`) | raw TCP or XHTTP carrier; UDP not implemented |
| OneSocks | `onesocks` (`os`) | AES-CTR 128/192/256, padding window; UDP not implemented |
| Oppa | `oppa` (`sslhop`) | TLS + raw 32-byte password; UDP-over-TLS channel |
| LightXtreme | `anytls` + `private-auth` / `platform-marker` | AUTH block replaces the 32-byte password hash |
| FastUP | `trojan` + `mpw` | effective password `lower_hex(MD5(password + mpw))` |
| AnyTLS over XHTTP | `anytls` + `transport: {type: xhttp, ...}` | TLS terminated by the carrier; `obfs-key` = Xray padding key |

## X365 auth

The XHTTP client injects `x-did`, `x-sig`, `Authorization` and `x-client-ip`
from the JSON file `X365_AUTH_FILE` (when set), else `<home>/x365-auth.json`.
Only X365 links read these fields, at link construction. Reload the profile after changing them.
Missing, unreadable or oversized (>8 KiB) files leave headers untouched.
Heysocks over XHTTP verifies certificates by default and honors `skip-cert-verify`.
XStream seed, extra hex and decoy hex fields are each limited to 8192 bytes.
OneSocks and XStream stage at most 8 KiB of ciphertext per writer under backpressure.

## Tests

`cargo test -p concord-proxy --lib` covers the LightXtreme timestamp vectors,
XStream token/key vectors and first-block round trip, OneSocks KDF/HMAC/header
vectors, padding parsing, Oppa UDP frame round trip and 2048-byte body limit.
