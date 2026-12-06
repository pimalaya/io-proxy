---
cairn: change
id: coroutine-v2
status: active
created: 2026-12-06
---

# The handshakes onto io-free

## Why

The family moves every io-* crate onto io-free, where a coroutine is a plain `async fn` asking its host requests of a shared vocabulary (io-free cairn/changes/family-migration). io-proxy still had its own model: `ProxyCoroutine`, a hand-written state machine per protocol, resumed with `Option<&[u8]>` and yielding `ProxyYield::WantsRead(n)` or `WantsWrite`. Its only consumer is pimalaya-stream, which runs the handshakes inside `Proxy::connect` and so inside `NetHost::connect`. The owner ruled on 2026-12-06 (question 8 of the migration plan) that the handshake stays a coroutine run inside pimalaya-stream's `NetHost`, so applications change nothing; this change ports the coroutines, and the stream change io-proxy-coroutine-v2 moves pimalaya-stream onto them.

## What

- The handshakes become `async fn` coroutines bounded by `coroutine::ProxyIo` (io-free's `NetRead` and `NetWrite`, nothing else: the connect to the proxy and any TLS on the tunnel stay the host's): `socks::v5::connect::socks5_connect(io, handle, &target, credentials)` and `http::connect::http_connect(io, handle, host, port, credentials)`, borrowing their arguments. `coroutine::Proxy` is the vocabulary of those two requests, which the std pump answers.
- `ProxyCoroutine`, `ProxyCoroutineState`, `ProxyYield` (the old one), `Socks5Connect` and `HttpConnect` go. The new `ProxyYield` is the request sum of `Proxy`.
- No over-read, kept in io-free's terms: a coroutine consumes exactly the bytes of its handshake (SOCKS5 its length-framed messages, HTTP its head up to the blank line), so the bytes past it stay unread in the host's buffer; a host whose buffer dies with the handshake (the std pump) reads one byte per read, so the socket itself stays at the tunnel's first byte.
- Errors: each handshake error gains `Net(NetError)`, the host's failure kept whole as its source; the end of the stream stays the protocol's `Eof`. `Socks5ConnectError::Malformed` goes: a read can no longer be short, the coroutine waits for the bytes its framing needs. Both errors lose `PartialEq` and `Eq`, which `NetError` lacks.
- `client` (feature `client`): `ProxyClientError` (no `Io` variant: an I/O failure reaches the coroutine as a `NetError`), the token `IO` and the handle `HANDLE`; under `std`, the blocking pump `client::run(stream, coroutine)` over any `Read + Write`, replacing `connect_socks5` and `connect_http`. It retries an interrupted read or write and answers any other failure to the coroutine, the `io::Error` whole as the source of `NetError::Failed`.
- A scripted test host in io-imap's shape (src/coroutine/script.rs: `script`, `run`, `Run`, `Step`), comparing writes as bytes, SOCKS5 being binary.

## Not done, on purpose

- No `ProxyClient`/`ProxyClientAsync` trait pair and no `ProxyClientStd`: the only host is pimalaya-stream's `NetHost`, which runs the handshakes through `client::run` inside its connect (ruling of 2026-12-06), applications never run them, and the crate's shape rule keeps its std client a free function over a stream the caller opened (no client struct). The std pump is the `run` of the pair, as a function. To revisit if an application host ever runs a handshake itself.
- No URL is printed anywhere in the crate, so io-http's `HttpUrlLog` has nothing to redact here; the proxy URLs live in pimalaya-stream, which redacts them (its change proxy-url-redaction).

## Consumers

pimalaya-stream's `Proxy::connect` and `NetHost::connect` (its change io-proxy-coroutine-v2): they call `client::run` with the new coroutines, the socket's read and write timeouts bounding each read and write as before. Applications see nothing; the error under a failed proxy handshake changes in one case, the end of the stream, now `Eof` of the handshake instead of the `UnexpectedEof` of a `read_exact`.
