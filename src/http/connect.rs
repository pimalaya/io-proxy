//! I/O-free coroutine running the HTTP `CONNECT` tunnel handshake
//! ([RFC 9110 §9.3.6]).
//!
//! Sends `CONNECT host:port HTTP/1.1` in authority-form and treats any
//! `2xx` response as a live tunnel. The response head is consumed up to its
//! blank-line terminator and no further, so no tunnel payload (a TLS
//! ServerHello, an IMAP/SMTP greeting) past the head is ever consumed: it
//! stays unread in the host's buffer, the target's first byte first.
//!
//! Only tunnelling is implemented; plaintext HTTP forward proxying
//! (absolute-URI request lines) and non-Basic proxy authentication (Digest,
//! NTLM, Negotiate) are out of scope.
//!
//! [RFC 9110 §9.3.6]: https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{error::Error, fmt, net::Ipv6Addr};

use base64_codec::codec::Base64Codec;
use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};
use secrecy::{ExposeSecret, SecretString};

use crate::coroutine::ProxyIo;

/// Cap on the proxy response head, to bound memory against a proxy that
/// never sends the blank-line terminator.
const MAX_HEAD_SIZE: usize = 64 * 1024;

/// The blank line ending the response head.
const HEAD_END: &[u8] = b"\r\n\r\n";

/// Failure causes during the HTTP `CONNECT` handshake.
#[derive(Clone, Debug)]
pub enum HttpConnectError {
    /// The target host is not a registered name or an IP literal.
    InvalidHost,
    /// The stream ended before the response head was complete.
    Eof,
    /// The proxy refused the tunnel with a non-2xx status.
    Refused(u16),
    /// The proxy status line could not be parsed.
    MalformedStatus,
    /// The response head exceeded the internal cap without terminating.
    HeadTooLarge,
    /// The host failed a read or a write.
    Net(NetError),
}

impl fmt::Display for HttpConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HTTP CONNECT failed: ")?;

        match self {
            Self::InvalidHost => f.write_str("invalid target host"),
            Self::Eof => f.write_str("reached unexpected EOF"),
            Self::Refused(status) => write!(f, "proxy refused the tunnel with status {status}"),
            Self::MalformedStatus => f.write_str("malformed status line"),
            Self::HeadTooLarge => f.write_str("proxy response head too large"),
            Self::Net(_) => f.write_str("network request failed"),
        }
    }
}

impl Error for HttpConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for HttpConnectError {
    /// The end of the stream is the handshake's [`Self::Eof`]; any other
    /// failure of the host is [`Self::Net`].
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// `Proxy-Authorization: Basic` credentials ([RFC 7617]).
///
/// The password is redacted from the [`Debug`] output. Per RFC 7617 the
/// username must not contain a colon; that is the caller's responsibility.
///
/// [RFC 7617]: https://www.rfc-editor.org/rfc/rfc7617
#[derive(Clone)]
pub struct HttpCredentials {
    username: String,
    password: SecretString,
}

impl HttpCredentials {
    /// Builds Basic credentials from a username and password.
    pub fn new(username: &str, password: SecretString) -> HttpCredentials {
        HttpCredentials {
            username: username.to_string(),
            password,
        }
    }

    /// Renders the `Proxy-Authorization` header value: `Basic <base64>`.
    ///
    /// The `user:password` pair is built with its exact capacity, so the
    /// [`SecretString`] takes its buffer as is: neither a push nor the
    /// shrink to a boxed `str` reallocates it, which would leave an
    /// unzeroized copy of the password behind. The base64 alphabet is
    /// ASCII, so the value is always UTF-8.
    fn header_value(&self) -> String {
        let password = self.password.expose_secret();

        let mut pair = String::with_capacity(self.username.len() + 1 + password.len());
        pair.push_str(&self.username);
        pair.push(':');
        pair.push_str(password);
        let pair = SecretString::from(pair);

        let mut value = b"Basic ".to_vec();
        Base64Codec::default().encode_vec(pair.expose_secret().as_bytes(), &mut value);
        String::from_utf8(value).unwrap_or_default()
    }
}

impl fmt::Debug for HttpCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpCredentials")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

/// Runs the HTTP `CONNECT` handshake on `handle`, a stream open to the
/// proxy, tunnelling to `host:port` and sending `Proxy-Authorization:
/// Basic` when `credentials` are given.
///
/// The host is a registered name or an IP literal ([RFC 3986 §3.2.2]); an
/// IPv6 literal is bracketed when it is not already. Any other host fails
/// with [`HttpConnectError::InvalidHost`] before anything is written.
///
/// The response head is bounded to 64 KiB. A host failing a read or a write
/// fails the handshake at once with [`HttpConnectError::Net`], an
/// interruption included: the stream is then mid-handshake, to be closed.
///
/// [RFC 3986 §3.2.2]: https://www.rfc-editor.org/rfc/rfc3986#section-3.2.2
pub async fn http_connect<V: ProxyIo>(
    io: Io<V>,
    handle: Handle,
    host: &str,
    port: u16,
    credentials: Option<&HttpCredentials>,
) -> Result<(), HttpConnectError> {
    let authority = http_authority(host, port)?;

    debug!("run http connect handshake");

    trace!("requesting connect tunnel");
    io.write_owned(handle, http_request(&authority, credentials))
        .await?;

    let mut scanned: usize = 0;
    let code = io
        .read_until(handle, |mut view| {
            let data = view.data();
            let head = &data[..data.len().min(MAX_HEAD_SIZE + 1)];
            let from = scanned.saturating_sub(HEAD_END.len() - 1);
            let end = head[from..]
                .windows(HEAD_END.len())
                .position(|window| window == HEAD_END);

            match end {
                Some(i) => {
                    let end = from + i + HEAD_END.len();
                    let code = http_status_code(&data[..end]);
                    view.consume(end);
                    Some(code)
                }
                None if data.len() > MAX_HEAD_SIZE => Some(Err(HttpConnectError::HeadTooLarge)),
                None => {
                    scanned = head.len();
                    None
                }
            }
        })
        .await??;

    trace!("status: {code}");

    if !(200..300).contains(&code) {
        return Err(HttpConnectError::Refused(code));
    }

    debug!("http tunnel established");
    Ok(())
}

/// The authority-form target of `host:port`, an IPv6 literal between
/// brackets.
fn http_authority(host: &str, port: u16) -> Result<String, HttpConnectError> {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));

    if host.parse::<Ipv6Addr>().is_ok() {
        Ok(format!("[{host}]:{port}"))
    } else if literal.is_some_and(|ip| ip.parse::<Ipv6Addr>().is_ok()) || is_reg_name(host) {
        Ok(format!("{host}:{port}"))
    } else {
        Err(HttpConnectError::InvalidHost)
    }
}

/// Renders the authority-form `CONNECT` request.
fn http_request(authority: &str, credentials: Option<&HttpCredentials>) -> Vec<u8> {
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");

    if let Some(credentials) = credentials {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&credentials.header_value());
        request.push_str("\r\n");
    }

    request.push_str("\r\n");
    request.into_bytes()
}

/// Parses the status code from the first line of the response `head`: a
/// version starting with `HTTP/`, then exactly three ASCII digits ([RFC
/// 9112 §4]).
///
/// [RFC 9112 §4]: https://www.rfc-editor.org/rfc/rfc9112#section-4
fn http_status_code(head: &[u8]) -> Result<u16, HttpConnectError> {
    let head = String::from_utf8_lossy(head);
    let line = head.lines().next().unwrap_or_default();
    let mut words = line.split_whitespace();

    if !words
        .next()
        .is_some_and(|version| version.starts_with("HTTP/"))
    {
        return Err(HttpConnectError::MalformedStatus);
    }

    match words.next() {
        Some(code) if code.len() == 3 && code.bytes().all(|byte| byte.is_ascii_digit()) => {
            code.parse().map_err(|_| HttpConnectError::MalformedStatus)
        }
        _ => Err(HttpConnectError::MalformedStatus),
    }
}

/// Tells whether `host` is a non-empty `reg-name` of RFC 3986 §3.2.2.
fn is_reg_name(host: &str) -> bool {
    let mut bytes = host.bytes();

    while let Some(byte) = bytes.next() {
        let valid = match byte {
            b'%' => (0..2).all(|_| bytes.next().is_some_and(|hex| hex.is_ascii_hexdigit())),
            b'-' | b'.' | b'_' | b'~' => true,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' => true,
            _ => byte.is_ascii_alphanumeric(),
        };

        if !valid {
            return false;
        }
    }

    !host.is_empty()
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use io_free::{io::Io, net::NetError};
    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Proxy,
            script::{HANDLE, Step::*, run, script},
        },
        http::connect::*,
    };

    const IO: Io<Proxy> = Io::new();

    const REQUEST: &[u8] = b"CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\n\r\n";

    #[test]
    fn request_authority_form_no_auth() {
        let steps = [
            Write(b"CONNECT imap.example.com:993 HTTP/1.1\r\nHost: imap.example.com:993\r\n\r\n"),
            Read(b"HTTP/1.1 200 Connection established\r\n\r\n"),
        ];

        let connect = http_connect(IO, HANDLE, "imap.example.com", 993, None);
        script(connect, &steps).unwrap();
    }

    #[test]
    fn request_includes_basic_auth() {
        let credentials = HttpCredentials::new("user", SecretString::from("pass"));
        let steps = [
            Write(b"CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"),
            Read(b"HTTP/1.1 200 OK\r\n\r\n"),
        ];

        let connect = http_connect(IO, HANDLE, "h", 1, Some(&credentials));
        script(connect, &steps).unwrap();

        let credentials = HttpCredentials::new("a", SecretString::from("b1"));
        let steps = [
            Write(
                b"CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\nProxy-Authorization: Basic YTpiMQ==\r\n\r\n",
            ),
            Read(b"HTTP/1.1 200 OK\r\n\r\n"),
        ];

        let connect = http_connect(IO, HANDLE, "h", 1, Some(&credentials));
        script(connect, &steps).unwrap();
    }

    #[test]
    fn established_on_2xx() {
        let steps = [
            Write(REQUEST),
            Read(b"HTTP/1.1 200 Connection established\r\n\r\n"),
        ];

        script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap();
    }

    #[test]
    fn accepts_http10_and_bare_200() {
        let steps = [Write(REQUEST), Read(b"HTTP/1.0 200 OK\r\n\r\n")];

        script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap();
    }

    #[test]
    fn refused_on_non_2xx() {
        let steps = [Write(REQUEST), Read(b"HTTP/1.1 403 Forbidden\r\n\r\n")];

        let err = script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap_err();

        assert!(matches!(err, HttpConnectError::Refused(403)), "got {err:?}");
    }

    #[test]
    fn malformed_status_line() {
        let steps = [Write(REQUEST), Read(b"garbage-without-code\r\n\r\n")];

        let err = script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap_err();

        assert!(
            matches!(err, HttpConnectError::MalformedStatus),
            "got {err:?}"
        );
    }

    /// The status line is `HTTP/`, a version, then exactly three digits
    /// ([RFC 9112 §4]).
    ///
    /// [RFC 9112 §4]: https://www.rfc-editor.org/rfc/rfc9112#section-4
    #[test]
    fn status_line_outside_the_grammar_is_malformed() {
        let heads: [&[u8]; 6] = [
            b"XTTP/1.1 200 OK\r\n\r\n",
            b"200 OK\r\n\r\n",
            b"HTTP/1.1 +200 OK\r\n\r\n",
            b"HTTP/1.1 0200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
        ];

        for head in heads {
            let steps = [Write(REQUEST), Read(head)];

            let err = script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap_err();

            assert!(
                matches!(err, HttpConnectError::MalformedStatus),
                "head: {:?}, got {err:?}",
                String::from_utf8_lossy(head)
            );
        }
    }

    #[test]
    fn debug_redacts_password() {
        let creds = HttpCredentials::new("alice", SecretString::from("secret"));
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("alice"));
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn ipv6_host_is_bracketed() {
        for host in ["2001:db8::1", "[2001:db8::1]"] {
            let steps = [
                Write(b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"),
                Read(b"HTTP/1.1 200 OK\r\n\r\n"),
            ];

            script(http_connect(IO, HANDLE, host, 443, None), &steps).unwrap();
        }
    }

    #[test]
    fn host_outside_the_grammar_is_rejected() {
        let hosts = [
            "h:1 HTTP/1.1\r\nX-Injected: 1\r\n\r\n",
            "",
            "a b",
            "a\tb",
            "a/b",
            "user@h",
            "h:1",
            "[::1",
            "[h]",
            "a%2",
            "h\u{e9}",
        ];

        for host in hosts {
            let err = script(http_connect(IO, HANDLE, host, 1, None), &[]).unwrap_err();

            assert!(
                matches!(err, HttpConnectError::InvalidHost),
                "host: {host:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn eof_in_head_returns_eof() {
        let steps = [Write(REQUEST), Read(b"")];

        let err = script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap_err();

        assert!(matches!(err, HttpConnectError::Eof), "got {err:?}");
    }

    /// The head ends at its first blank line, whatever the reads: one split
    /// across reads completes, and what follows it in the same read stays
    /// unread for whatever runs next on the stream.
    #[test]
    fn bytes_past_the_head_stay_unread() {
        let steps = [
            Write(REQUEST),
            Read(b"HTTP/1.1 200 OK\r\nVia: p\r"),
            Read(b"\n\r"),
            Read(b"\n* OK IMAP ready\r\n\r\n"),
        ];

        let run = run(http_connect(IO, HANDLE, "h", 1, None), &steps);

        run.output.unwrap();
        assert_eq!(run.unread, b"* OK IMAP ready\r\n\r\n");
    }

    /// The status comes from the head alone, never from the tunnel bytes
    /// read with it.
    #[test]
    fn status_is_read_from_the_head_only() {
        let steps = [
            Write(REQUEST),
            Read(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"),
        ];

        let run = run(http_connect(IO, HANDLE, "h", 1, None), &steps);

        let err = run.output.unwrap_err();
        assert!(matches!(err, HttpConnectError::Refused(407)), "got {err:?}");
        assert_eq!(run.unread, b"HTTP/1.1 200 OK\r\n\r\n");
    }

    /// A proxy never ending its head fails once it passes 64 KiB, the
    /// bytes it sent left unread.
    #[test]
    fn endless_head_is_too_large() {
        let line = [b'x'; 1000];
        let steps = [Write(REQUEST), ReadForever(&line)];

        let run = run(http_connect(IO, HANDLE, "h", 1, None), &steps);

        let err = run.output.unwrap_err();
        assert!(matches!(err, HttpConnectError::HeadTooLarge), "got {err:?}");
        assert!(run.unread.len() > MAX_HEAD_SIZE);
    }

    /// The bound is 0.3.0's, byte for byte: a head whose blank line ends
    /// at byte 64 KiB + 1 is taken, one byte more is too large, whatever
    /// follows in the same read.
    #[test]
    fn head_bound_is_exact() {
        let mut taken = String::from("HTTP/1.1 200 OK\r\nX: ");
        let fill = MAX_HEAD_SIZE + 1 - taken.len() - HEAD_END.len();
        taken.extend(core::iter::repeat_n('y', fill));
        taken.push_str("\r\n\r\ntunnel");

        let steps = [Write(REQUEST), Read(taken.as_bytes())];
        let run = run(http_connect(IO, HANDLE, "h", 1, None), &steps);
        run.output.unwrap();
        assert_eq!(run.unread, b"tunnel");

        let mut refused = String::from("HTTP/1.1 200 OK\r\nX: y");
        refused.extend(core::iter::repeat_n('y', fill));
        refused.push_str("\r\n\r\n");

        let steps = [Write(REQUEST), Read(refused.as_bytes())];
        let err = script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap_err();
        assert!(matches!(err, HttpConnectError::HeadTooLarge), "got {err:?}");
    }

    /// A host failing a read ends the handshake at once with its error.
    #[test]
    fn failed_read_returns_net_error() {
        let steps = [Write(REQUEST), Fail(NetError::Interrupted)];

        let err = script(http_connect(IO, HANDLE, "h", 1, None), &steps).unwrap_err();

        assert!(
            matches!(err, HttpConnectError::Net(NetError::Interrupted)),
            "got {err:?}"
        );
    }
}
