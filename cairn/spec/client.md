---
cairn: spec
capability: client
status: current
---

# Client

The `client` module: the error, vocabulary token and handle every host of the handshakes uses, behind the `client` feature, and an optional standard, blocking pump driving the handshakes over any `Read + Write` stream, behind the `std` feature. The pump is the only layer that touches std; the crate opens no connections of its own and negotiates no TLS. The caller connects to the proxy, runs a handshake, then owns the live tunnel.

### Requirement: Feature gate
The `client` module SHALL be gated on the `client` feature and hold `ProxyClientError`, the vocabulary token `IO` and the handle `HANDLE`. The std pump SHALL be gated on the `std` feature, the only feature that pulls std into the build, implying `client`.

### Requirement: Exact-read pump
`client::run` SHALL drive a handshake to completion over any `Read + Write` stream already connected to the proxy, answering every request with it: each write in full, each read with one byte, so that on return the stream holds every byte past the handshake. A read or a write interrupted (`ErrorKind::Interrupted`) SHALL be tried again; any other failure SHALL be answered to the coroutine as `NetError::Failed`, the `io::Error` whole as its source. A socket timeout is such a failure: a read or a write passing the stream's timeout SHALL reach the caller as the `io::Error` of kind `TimedOut` (or `WouldBlock`, as Unix reports it) in the source chain of the handshake's `Net` error, never as `NetError::TimedOut`; pimalaya-stream's `proxy::timed_out` relies on it to tell a proxy handshake timing out. A stream ending before the handshake completes SHALL surface as the handshake's `Eof` error.

### Requirement: Entry points
`client::run(stream, coroutine)` SHALL be the std entry point, taking a handshake built with `IO` and `HANDLE` (`socks5_connect`, `http_connect`), and SHALL surface failures through `ProxyClientError`, wrapping the handshake error, which carries any stream I/O error in its source chain.
