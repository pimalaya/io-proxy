---
cairn: delta
change: coroutine-v2
---

## ADDED Requirements

### Requirement: Network failures (coroutines)

A host failing a read or a write SHALL fail the handshake at once with the `Net` variant of its handshake error, the host's `NetError` kept whole as its source. An interruption (`NetError::Interrupted`) SHALL be returned the same way, never absorbed: the stream is then mid-handshake, for its host to close. A write failing SHALL end the handshake before any read.

#### Scenario: A read interrupted
- **WHEN** the host answers the read of the SOCKS5 method selection `NetError::Interrupted`
- **THEN** `socks5_connect` returns `Socks5ConnectError::Net(NetError::Interrupted)` at once

### Requirement: Credential bounds (socks5)

`Socks5Credentials::new` SHALL refuse a username or a password outside the 1 to 255 bytes RFC 1929 carries: `UsernameEmpty` or `PasswordEmpty` for an empty one, `UsernameTooLong` or `PasswordTooLong` past 255 bytes.

#### Scenario: A username without a password
- **WHEN** `Socks5Credentials::new` is given the username `user` and an empty password
- **THEN** it fails with `Socks5CredentialsError::PasswordEmpty`

## MODIFIED Requirements

### Requirement: Yield redaction (coroutines)

`ProxyYield` and the futures of `socks5_connect` and `http_connect` SHALL implement no `Debug`, so no request or handshake in flight prints the bytes it writes, credentials included: they leave the coroutine only in the write the host performs. A test SHALL guard it, failing if io-free's request sums ever gain a `Debug`.

### Requirement: Coroutine contract (coroutines)

Each handshake SHALL be an `async fn` coroutine on io-free taking a vocabulary token (`Io<V>`) and the `Handle` of a stream the host opened to the proxy, bounded by `ProxyIo`: io-free's `NetRead` and `NetWrite`, and nothing else. It SHALL ask no connect, no TLS upgrade and no close: the connect to the proxy, and what runs on the tunnel, are the host's. It SHALL return `Result<(), Error>`, `Error` being the protocol's handshake error. `coroutine::Proxy` SHALL be the vocabulary of those two requests.

### Requirement: End of stream (coroutines)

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

### Requirement: No over-read (coroutines)

A coroutine SHALL consume exactly the bytes of its handshake: length-framed protocols their messages by their exact length, delimiter-framed protocols their head up to its terminator, whatever the reads brought. The bytes past the handshake SHALL stay unread in the host's buffer, the target's first byte first, for whatever runs next on the stream. A host whose buffer dies with the handshake SHALL read one byte per read, so the socket itself is left at the target's first byte.

#### Scenario: Tunnel bytes in the read of the reply
- **WHEN** one read brings the SOCKS5 success reply and the target's first bytes
- **THEN** `socks5_connect` completes and those bytes are unread in the host's buffer

### Requirement: Feature gate (client)

The `client` module SHALL be gated on the `client` feature and hold `ProxyClientError`, the vocabulary token `IO` and the handle `HANDLE`. The std pump SHALL be gated on the `std` feature, the only feature that pulls std into the build, implying `client`.

### Requirement: Exact-read pump (client)

`client::run` SHALL drive a handshake to completion over any `Read + Write` stream already connected to the proxy, answering every request with it: each write in full, each read with one byte, so that on return the stream holds every byte past the handshake. A read or a write interrupted (`ErrorKind::Interrupted`) SHALL be tried again; any other failure SHALL be answered to the coroutine as `NetError::Failed`, the `io::Error` whole as its source. A socket timeout is such a failure: a read or a write passing the stream's timeout SHALL reach the caller as the `io::Error` of kind `TimedOut` (or `WouldBlock`, as Unix reports it) in the source chain of the handshake's `Net` error, never as `NetError::TimedOut`; pimalaya-stream's `proxy::timed_out` relies on it to tell a proxy handshake timing out. A stream ending before the handshake completes SHALL surface as the handshake's `Eof` error.

### Requirement: Entry points (client)

`client::run(stream, coroutine)` SHALL be the std entry point, taking a handshake built with `IO` and `HANDLE` (`socks5_connect`, `http_connect`), and SHALL surface failures through `ProxyClientError`, wrapping the handshake error, which carries any stream I/O error in its source chain.

### Requirement: CONNECT request (http-connect)

`http_connect` SHALL send an authority-form `CONNECT host:port HTTP/1.1` request carrying a matching `Host` header. When `HttpCredentials` are provided it SHALL add a `Proxy-Authorization: Basic` header (RFC 7617) built from them.

### Requirement: Target host validation (http-connect)

`http_connect` SHALL accept as host only a non-empty registered name of RFC 3986 section 3.2.2 (unreserved characters, percent-encoded octets and sub-delimiters, which covers IPv4 literals) or an IPv6 literal, bare or bracketed, and SHALL fail with `HttpConnectError::InvalidHost` otherwise, before asking anything of its host. It SHALL write an IPv6 literal between brackets, adding them when missing.

#### Scenario: A bare IPv6 literal
- **WHEN** the host is `2001:db8::1` and the port 443
- **THEN** the request line is `CONNECT [2001:db8::1]:443 HTTP/1.1`, the same as for the host `[2001:db8::1]`

#### Scenario: A host holding a line break
- **WHEN** the host holds a CR, a LF, a space, a `/`, an `@`, a `:` outside an IPv6 literal, a byte outside ASCII, or is empty
- **THEN** `http_connect` fails with `HttpConnectError::InvalidHost` and nothing is written

### Requirement: Response handling (http-connect)

`http_connect` SHALL consume the response head up to its first `\r\n\r\n` terminator and no further, and read its status from the head alone. It SHALL treat any 2xx status as an open tunnel, fail with a refused error carrying the status code otherwise, fail with `MalformedStatus` on a status line outside its grammar (a version starting with `HTTP/`, then a status code of exactly three ASCII digits, RFC 9112 section 4), fail with an end-of-stream error when the stream ends inside the head, and bound the head against a proxy that never terminates it: a head whose terminator ends within its first 64 KiB + 1 bytes SHALL be taken, and more than 64 KiB held without one SHALL fail with `HttpConnectError::HeadTooLarge`.

#### Scenario: A refusal followed by more bytes
- **WHEN** one read brings a `407` head and, past its blank line, a `200` one
- **THEN** `http_connect` fails with `Refused(407)` and the bytes past the first head stay unread

#### Scenario: A status code outside the grammar
- **WHEN** the status line is `HTTP/1.1 +200 OK`, `HTTP/1.1 0200 OK` or `XTTP/1.1 200 OK`
- **THEN** `http_connect` fails with `HttpConnectError::MalformedStatus`, never opens the tunnel

### Requirement: Credential redaction (http-connect)

`HttpCredentials` SHALL hold the password in a `SecretString` and redact it from its `Debug` output. `http_connect` SHALL render the request when it writes it, handing it to its host, and SHALL never log it.

### Requirement: Method negotiation (socks5)

`socks5_connect` SHALL open the handshake by offering the no-authentication method, plus the username/password method when credentials are present. It SHALL fail if the proxy returns a version other than `0x05`, selects the no-acceptable-methods sentinel, or selects a method that was not offered.

### Requirement: Username/password authentication (socks5)

When the proxy selects username/password, `socks5_connect` SHALL run the RFC 1929 sub-negotiation with the caller's `Socks5Credentials` and fail on a rejected status or an auth version other than `0x01`. When the proxy requires authentication but no credentials were provided, it SHALL fail with an authentication-required error rather than proceeding.

### Requirement: Reply handling (socks5)

`socks5_connect` SHALL parse the reply head, surface a non-zero reply code as a `Socks5Reply` (or an unknown-reply error outside the RFC 1928 range), and consume the bound address (IPv4, IPv6, or length-prefixed domain) so the bytes past it are the tunnel's. It SHALL report the tunnel open only once it consumed the whole bound address.

### Requirement: Feature layering (packaging)

The crate SHALL follow the family's layered feature shape (GUIDELINES cargo-006) without a TLS layer, since it opens no connection: a `client` feature SHALL gate the client side (the `coroutine` vocabulary and the `client` module) and pull io-free, the `socks5` and `http` protocol features SHALL each imply `client` and gate their own coroutines, and a `std` feature, implying `client`, SHALL gate the std-blocking pump. Beside `client`, the one exception the rule names, a feature is justified only when it changes the crate set. The default SHALL enable `client`, `socks5`, `http` and `std`. The crate has no server side, no TLS features and no `vendored` feature. The `http` feature SHALL pull in base64-codec for Basic proxy authorization. The crate SHALL depend on secrecy, without its default features, for the proxy passwords of both protocols. Until io-free is released, the crate SHALL take it by a `[patch.crates-io]` git pin on its `coroutine-v2` branch.

### Requirement: Source layout (packaging)

The source tree SHALL be organised one module per protocol (`socks`, `http`), each behind its feature, with the SOCKS protocol versioned from within (`socks::v5`). The vocabulary, the client token, handle and error, and the std pump SHALL live at the crate root (`coroutine`, `client`).

## REMOVED Requirements

### Requirement: Shared yield (coroutines)

The coroutines yield io-free's `NetRead` and `NetWrite`, whose contract io-free's spec holds; "Coroutine contract" above names them.

### Requirement: Resume after completion (coroutines)

io-free's pump panics on a coroutine resumed after its completion (io-free cairn/spec/driver.md, "One answer per request"); the coroutines hold no state of their own to guard.
