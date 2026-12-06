---
cairn: tasks
change: coroutine-v2
---

# Tasks

- [x] Cargo.toml: `client` pulls io-free, taken by a `[patch.crates-io]` git pin on its `coroutine-v2` branch (deny.toml already allows the pimalaya org)
- [x] src/coroutine.rs: vocabulary `Proxy` (`NetRead`, `NetWrite`), bound `ProxyIo`; the old trait, state and yield removed
- [x] src/socks/v5/connect.rs: `socks5_connect`, exact consumption through `read_until`, `Net` variant, `Malformed` removed
- [x] src/http/connect.rs: `http_connect`, host validated before any write, head scanned from a kept offset and bounded as master (a head ending at byte 64 KiB + 1 is taken), `Net` variant
- [x] src/client.rs: `ProxyClientError`, `IO`, `HANDLE` under `client`; `run` under `std`, one byte per read, interrupted reads and writes retried
- [x] src/coroutine/script.rs: scripted host in io-imap's shape
- [x] Tests of master kept under their names, but: `coroutine::tests::debug_omits_written_bytes` removed (the old `ProxyYield` is gone, and io-free's request sums implement no `Debug`, so no yield prints the bytes), `http::connect::tests::debug_omits_credentials` removed (no coroutine value with a `Debug` exists any more; `debug_redacts_password` keeps the credentials' own), `socks::v5::connect::tests::short_reply_tail_returns_malformed` renamed `short_reply_tail_then_eof_returns_eof` (a short read is no longer an error: the coroutine waits for the rest, and the stream ending first fails it), `client::socks5_tests::end_of_stream_surfaces_as_io_error` renamed `end_of_stream_surfaces_as_eof` (the coroutine sees the end of the stream itself)
- [x] Tests added for the port's risks: `messages_split_across_reads_complete`, `bytes_past_the_reply_stay_unread`, `failed_read_returns_net_error` and `failed_write_returns_before_reading` (SOCKS5); `bytes_past_the_head_stay_unread`, `status_is_read_from_the_head_only`, `endless_head_is_too_large`, `head_bound_is_exact` and `failed_read_returns_net_error` (HTTP); `interrupted_read_is_tried_again` and `stream_failure_keeps_its_io_error` (std pump)
- [x] Example and the live tests of tests/proxy.rs on the new API, under their names
- [x] README, CONTRIBUTING feature matrix, CHANGELOG
- [x] Fresh review, 2026-12-06: src/coroutine.rs, a probe test (`yield_implements_no_debug`, `socks5_connect_implements_no_debug`, `http_connect_implements_no_debug`) that `ProxyYield` and the handshake futures implement no `Debug`, so the written auth bytes never print; it fails when a `Debug` is added to `ProxyYield`, checked by hand, and a control asserts it sees `NetError`'s
- [x] Fresh review: src/socks/v5/connect.rs, tests for the branches no test reached: `ipv6_reply_consumes_its_bound_address`, `unknown_address_type`, `unsupported_auth_method`, `unexpected_auth_version`, `unknown_reply`
- [x] Fresh review: src/coroutine.rs, `mod script` gated on `all(test, any(feature = "socks5", feature = "http"))`, so clippy `--all-targets` is clean under `--no-default-features --features client` and `--features std`
- [x] Fresh review: the reasons the comment sweep deleted, back as `///` docs on `HttpCredentials::header_value` (the exact capacity keeps the password out of an unzeroized reallocation) and on tests/proxy.rs `socks5_wrong_credentials` (3proxy denies at the request, so `AuthRejected | Reply(_)` both pass)
- [x] Fresh review: the pump's socket timeout reaching the caller as the `io::Error` (`TimedOut` or `WouldBlock`) under `NetError::Failed` written into the delta and `client::run`'s docs; `stream_failure_keeps_its_io_error` now covers both kinds
- [x] Fresh review, inherited from master: `Socks5Credentials::new` refuses an empty username or password (`UsernameEmpty`, `PasswordEmpty`; test `rejects_empty_fields`, failing on the old code); `http_status_code` requires the `HTTP/` prefix and exactly three ASCII digits (test `status_line_outside_the_grammar_is_malformed`, failing on the old code)
- [x] Live run of tests/proxy.sh (Docker), by CI's proxy-tests job once pushed (the proxy-tests job passed on 14c92a2, 2026-12-06; ticked by pre-merge-review)
- [x] Fold into spec/ (client, coroutines, http-connect, socks5, packaging) and log, once landed
