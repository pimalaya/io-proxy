---
cairn: tasks
change: pre-merge-review
---

- [x] Errors by hand: `Socks5AddressError`, `Socks5CredentialsError`, `Socks5ConnectError`, `HttpConnectError`, `ProxyClientError` (forwarding message and source through `inner`, which also builds with neither protocol feature); thiserror out of Cargo.toml and Cargo.lock
- [x] cairn/spec/packaging.md: the io-free pin worded for after the merge
- [x] coroutine-v2 tasks.md: live proxy-tests task ticked
- [x] `head_bound_is_exact` doc: 0.3.0, not master
- [x] CHANGELOG folded, MSRV 1.92
- [x] Cargo.lock: io-free on its pushed `coroutine-v2` head
- [x] Feature builds: `--no-default-features` alone and with `client`, `socks5`, `http`, `std`, `std,socks5`, and `--all-features`, clippy clean
- [x] Fold, log
