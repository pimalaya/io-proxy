---
cairn: spec
capability: http-connect
status: current
---

# HTTP CONNECT

Client-side HTTP `CONNECT` tunnelling (RFC 9110 §9.3.6), behind the `http` feature. `CONNECT` exists only to establish a proxy tunnel, so it lives in this proxy crate rather than in a general HTTP crate. Plaintext HTTP forward proxying (absolute-URI request lines) and non-Basic proxy authentication (Digest, NTLM, Negotiate) are out of scope.

### Requirement: CONNECT request
`http_connect` SHALL send an authority-form `CONNECT host:port HTTP/1.1` request carrying a matching `Host` header. When `HttpCredentials` are provided it SHALL add a `Proxy-Authorization: Basic` header (RFC 7617) built from them.

### Requirement: Target host validation
`http_connect` SHALL accept as host only a non-empty registered name of RFC 3986 section 3.2.2 (unreserved characters, percent-encoded octets and sub-delimiters, which covers IPv4 literals) or an IPv6 literal, bare or bracketed, and SHALL fail with `HttpConnectError::InvalidHost` otherwise, before asking anything of its host. It SHALL write an IPv6 literal between brackets, adding them when missing.

#### Scenario: A bare IPv6 literal
- **WHEN** the host is `2001:db8::1` and the port 443
- **THEN** the request line is `CONNECT [2001:db8::1]:443 HTTP/1.1`, the same as for the host `[2001:db8::1]`

#### Scenario: A host holding a line break
- **WHEN** the host holds a CR, a LF, a space, a `/`, an `@`, a `:` outside an IPv6 literal, a byte outside ASCII, or is empty
- **THEN** `http_connect` fails with `HttpConnectError::InvalidHost` and nothing is written

### Requirement: Response handling
`http_connect` SHALL consume the response head up to its first `\r\n\r\n` terminator and no further, and read its status from the head alone. It SHALL treat any 2xx status as an open tunnel, fail with a refused error carrying the status code otherwise, fail with `MalformedStatus` on a status line outside its grammar (a version starting with `HTTP/`, then a status code of exactly three ASCII digits, RFC 9112 section 4), fail with an end-of-stream error when the stream ends inside the head, and bound the head against a proxy that never terminates it: a head whose terminator ends within its first 64 KiB + 1 bytes SHALL be taken, and more than 64 KiB held without one SHALL fail with `HttpConnectError::HeadTooLarge`.

#### Scenario: A refusal followed by more bytes
- **WHEN** one read brings a `407` head and, past its blank line, a `200` one
- **THEN** `http_connect` fails with `Refused(407)` and the bytes past the first head stay unread

#### Scenario: A status code outside the grammar
- **WHEN** the status line is `HTTP/1.1 +200 OK`, `HTTP/1.1 0200 OK` or `XTTP/1.1 200 OK`
- **THEN** `http_connect` fails with `HttpConnectError::MalformedStatus`, never opens the tunnel

### Requirement: Credential redaction
`HttpCredentials` SHALL hold the password in a `SecretString` and redact it from its `Debug` output. `http_connect` SHALL render the request when it writes it, handing it to its host, and SHALL never log it.
