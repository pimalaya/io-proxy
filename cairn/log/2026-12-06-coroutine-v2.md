---
cairn: log
change: coroutine-v2
landed: 2026-12-06
---

# The handshakes onto io-free

Part of the family's move of every io-* crate onto io-free (io-free cairn/changes/family-migration). The owner ruled on 2026-12-06 (question 8 of the migration plan) that a proxy handshake stays a coroutine run inside pimalaya-stream's `NetHost`, so applications change nothing; this change ports the coroutines, and pimalaya-stream's change io-proxy-coroutine-v2 moves its `Proxy::connect` onto them.

## What landed

- The handshakes are `async fn` coroutines bounded by `coroutine::ProxyIo`, io-free's `NetRead` and `NetWrite` and nothing else: `socks::v5::connect::socks5_connect(io, handle, &target, credentials)` and `http::connect::http_connect(io, handle, host, port, credentials)`, borrowing their arguments. `coroutine::Proxy` is the vocabulary of the two requests, and `ProxyYield` its request sum.
- `ProxyCoroutine`, `ProxyCoroutineState`, the old `ProxyYield`, `Socks5Connect` and `HttpConnect` are gone.
- A coroutine consumes exactly the bytes of its handshake, the bytes past it left unread in the host's buffer; the std pump reads one byte per read, so the socket stays at the tunnel's first byte.
- Each handshake error gained `Net(NetError)`, the host's failure kept whole as its source; `Socks5ConnectError::Malformed` is gone, a short read being waited out; both errors lost `PartialEq` and `Eq`.
- The `client` feature holds `ProxyClientError` (no `Io` variant), the token `IO` and the handle `HANDLE`; under `std`, `client::run(stream, coroutine)` over any `Read + Write` replaces `connect_socks5` and `connect_http`, retrying an interrupted read or write and answering any other failure as `NetError::Failed`.
- io-free comes by a `[patch.crates-io]` git pin on its `coroutine-v2` branch. A scripted test host (src/coroutine/script.rs) in io-imap's shape compares writes as bytes.

Not done on purpose: no `ProxyClient`/`ProxyClientAsync` trait pair and no `ProxyClientStd`, since the only host is pimalaya-stream's `NetHost` and the std pump is the `run` of the pair as a function; to revisit if an application host ever runs a handshake itself.

## Capabilities moved

- coroutines: "Coroutine contract", "End of stream" (a short read is waited out, so the short bound address scenario now ends in `Eof`), "Yield redaction" (no `Debug` at all) and "No over-read" (bytes left in the host's buffer, with a scenario) replaced; "Shared yield" and "Resume after completion" removed, io-free's spec holding both; "Network failures" added; the file's intro describes an `async fn` on io-free.
- client: "Feature gate", "Exact-read pump" (one byte per read, interruptions retried, a socket timeout kept as the `io::Error`) and "Entry points" (`client::run`) replaced; the file's intro names the `client` module beside the std pump.
- http-connect: "CONNECT request", "Target host validation", "Response handling" (status read from the head alone, the status-line grammar, the exact 64 KiB bound, two scenarios added) and "Credential redaction" replaced.
- socks5: "Method negotiation", "Username/password authentication" and "Reply handling" replaced; "Credential bounds" added.
- packaging: "Feature layering" (io-free pulled by `client`, its git pin) and "Source layout" replaced.

## Review findings fixed (fresh review, 2026-12-06)

- A probe test (`yield_implements_no_debug`, `socks5_connect_implements_no_debug`, `http_connect_implements_no_debug`) that `ProxyYield` and the handshake futures implement no `Debug`; it fails when a `Debug` is added to `ProxyYield`, checked by hand, and a control asserts it sees `NetError`'s.
- Tests for the SOCKS5 branches no test reached: `ipv6_reply_consumes_its_bound_address`, `unknown_address_type`, `unsupported_auth_method`, `unexpected_auth_version`, `unknown_reply`.
- `mod script` gated on `all(test, any(feature = "socks5", feature = "http"))`, so clippy `--all-targets` is clean under `--no-default-features --features client` and `--features std`.
- The reasons the comment sweep deleted are back as `///` docs on `HttpCredentials::header_value` and on tests/proxy.rs `socks5_wrong_credentials`.
- The pump's socket timeout reaches the caller as the `io::Error` (`TimedOut` or `WouldBlock`) under `NetError::Failed`, in the spec and `client::run`'s docs; `stream_failure_keeps_its_io_error` covers both kinds.
- Inherited from master: `Socks5Credentials::new` refuses an empty username or password (test `rejects_empty_fields`, failing on the old code); `http_status_code` requires the `HTTP/` prefix and exactly three ASCII digits (test `status_line_outside_the_grammar_is_malformed`, failing on the old code).

## Tests

Kept under their names, but: `coroutine::tests::debug_omits_written_bytes` and `http::connect::tests::debug_omits_credentials` removed (no value with a `Debug` prints the written bytes any more); `socks::v5::connect::tests::short_reply_tail_returns_malformed` renamed `short_reply_tail_then_eof_returns_eof`; `client::socks5_tests::end_of_stream_surfaces_as_io_error` renamed `end_of_stream_surfaces_as_eof`. The tests added for the port's risks are listed in the change's tasks.md. The example and the live tests of tests/proxy.rs run on the new API under their names.

## Verification

As tasks.md records: the two inherited fixes' tests seen failing on the old code, the `Debug` probe checked by hand against an added `Debug`, and clippy `--all-targets` clean under `--no-default-features --features client` and `--features std`.

## Left open

- The live run of tests/proxy.sh (Docker), by CI's proxy-tests job once pushed.
- pimalaya-stream's change io-proxy-coroutine-v2 moves `Proxy::connect` and `NetHost::connect` onto the new coroutines, in that repository.
