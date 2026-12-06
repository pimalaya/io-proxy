---
cairn: spec
capability: coroutines
status: current
---

# Coroutines

Every proxy handshake is an I/O-free coroutine: an `async fn` on io-free that asks its host to read and write on a stream instead of performing I/O itself. The host owns the socket and answers the requests, whatever the runtime (blocking, async, in-memory tests). The vocabulary is shared by every protocol and lives in the crate-root `coroutine` module.

### Requirement: Coroutine contract
Each handshake SHALL be an `async fn` coroutine on io-free taking a vocabulary token (`Io<V>`) and the `Handle` of a stream the host opened to the proxy, bounded by `ProxyIo`: io-free's `NetRead` and `NetWrite`, and nothing else. It SHALL ask no connect, no TLS upgrade and no close: the connect to the proxy, and what runs on the tunnel, are the host's. It SHALL return `Result<(), Error>`, `Error` being the protocol's handshake error. `coroutine::Proxy` SHALL be the vocabulary of those two requests.

### Requirement: End of stream
A stream ending before the handshake is complete SHALL fail it with the `Eof` variant of its handshake error. A read bringing fewer bytes than a message's framing needs SHALL neither fail nor complete the handshake: the coroutine reads again until it holds them, and never reports the tunnel open before it consumed the whole reply.

#### Scenario: The proxy closes after the SOCKS5 reply head
- **WHEN** `socks5_connect` read a reply head announcing an IPv4 bound address and the stream ends
- **THEN** it returns `Socks5ConnectError::Eof`

#### Scenario: A short bound address
- **WHEN** `socks5_connect` reads 2 of the 6 bytes of an IPv4 bound address, then the stream ends
- **THEN** it returns `Socks5ConnectError::Eof`, never success

#### Scenario: The proxy closes inside the HTTP response head
- **WHEN** the stream ends before the blank line of the HTTP response head
- **THEN** `http_connect` returns `HttpConnectError::Eof`

### Requirement: Yield redaction
`ProxyYield` and the futures of `socks5_connect` and `http_connect` SHALL implement no `Debug`, so no request or handshake in flight prints the bytes it writes, credentials included: they leave the coroutine only in the write the host performs. A test SHALL guard it, failing if io-free's request sums ever gain a `Debug`.

### Requirement: No over-read
A coroutine SHALL consume exactly the bytes of its handshake: length-framed protocols their messages by their exact length, delimiter-framed protocols their head up to its terminator, whatever the reads brought. The bytes past the handshake SHALL stay unread in the host's buffer, the target's first byte first, for whatever runs next on the stream. A host whose buffer dies with the handshake SHALL read one byte per read, so the socket itself is left at the target's first byte.

#### Scenario: Tunnel bytes in the read of the reply
- **WHEN** one read brings the SOCKS5 success reply and the target's first bytes
- **THEN** `socks5_connect` completes and those bytes are unread in the host's buffer

### Requirement: Network failures
A host failing a read or a write SHALL fail the handshake at once with the `Net` variant of its handshake error, the host's `NetError` kept whole as its source. An interruption (`NetError::Interrupted`) SHALL be returned the same way, never absorbed: the stream is then mid-handshake, for its host to close. A write failing SHALL end the handshake before any read.

#### Scenario: A read interrupted
- **WHEN** the host answers the read of the SOCKS5 method selection `NetError::Interrupted`
- **THEN** `socks5_connect` returns `Socks5ConnectError::Net(NetError::Interrupted)` at once
