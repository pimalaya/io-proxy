//! I/O-free coroutine running the SOCKS5 client `CONNECT` handshake
//! ([RFC 1928] method negotiation + request/reply, [RFC 1929] auth).
//!
//! On success the tunnel to the target is open. The coroutine consumes each
//! length-framed message by its exact length, the bound address of the
//! reply included, so the bytes past the reply stay unread in the host's
//! buffer, the target's first byte first.
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929

use core::{error::Error, fmt};

use alloc::vec::Vec;

use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::{
    coroutine::ProxyIo,
    socks::v5::{
        ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTH_VERSION, CMD_CONNECT, METHOD_NO_ACCEPTABLE,
        METHOD_NO_AUTH, METHOD_USER_PASS, RSV, VERSION, address::Socks5Address,
        auth::Socks5Credentials, message::Socks5Reply,
    },
};

/// Failure causes during the SOCKS5 `CONNECT` handshake.
#[derive(Clone, Debug)]
pub enum Socks5ConnectError {
    /// The proxy replied with a SOCKS version other than `0x05`.
    UnexpectedVersion(u8),
    /// The proxy accepted none of the offered authentication methods.
    NoAcceptableAuthMethod,
    /// The proxy selected an authentication method the client did not
    /// offer or does not support.
    UnsupportedAuthMethod(u8),
    /// The proxy asked for username/password auth but no credentials were
    /// configured.
    AuthRequired,
    /// The auth sub-negotiation carried a version other than `0x01`.
    UnexpectedAuthVersion(u8),
    /// The proxy rejected the username/password credentials.
    AuthRejected,
    /// The proxy refused the `CONNECT` with a known reply code.
    Reply(Socks5Reply),
    /// The proxy replied with a reply code outside the RFC 1928 range.
    UnknownReply(u8),
    /// The proxy reply used an address type the client cannot parse.
    UnknownAddressType(u8),
    /// The stream ended before the handshake was complete.
    Eof,
    /// The host failed a read or a write.
    Net(NetError),
}

impl fmt::Display for Socks5ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SOCKS5 connect failed: ")?;

        match self {
            Self::UnexpectedVersion(v) => {
                write!(f, "proxy returned version {v:#04x}, expected 0x05")
            }
            Self::NoAcceptableAuthMethod => {
                f.write_str("proxy rejected all offered authentication methods")
            }
            Self::UnsupportedAuthMethod(m) => {
                write!(
                    f,
                    "proxy selected unsupported authentication method {m:#04x}"
                )
            }
            Self::AuthRequired => {
                f.write_str("proxy requires authentication but no credentials were provided")
            }
            Self::UnexpectedAuthVersion(v) => {
                write!(
                    f,
                    "invalid auth sub-negotiation version {v:#04x}, expected 0x01"
                )
            }
            Self::AuthRejected => f.write_str("proxy rejected the username/password credentials"),
            Self::Reply(reply) => write!(f, "{reply}"),
            Self::UnknownReply(code) => write!(f, "proxy returned unknown reply code {code:#04x}"),
            Self::UnknownAddressType(atyp) => {
                write!(f, "proxy returned unknown address type {atyp:#04x}")
            }
            Self::Eof => f.write_str("reached unexpected EOF"),
            Self::Net(_) => f.write_str("network request failed"),
        }
    }
}

impl Error for Socks5ConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for Socks5ConnectError {
    /// The end of the stream is the handshake's [`Self::Eof`]; any other
    /// failure of the host is [`Self::Net`].
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// Runs the SOCKS5 `CONNECT` handshake on `handle`, a stream open to the
/// proxy, tunnelling to `target` and authenticating with `credentials` if
/// the proxy asks for username/password.
///
/// It offers the no-authentication method, plus username/password when
/// `credentials` are given, and consumes the reply's bound address whole
/// before reporting the tunnel open. A host failing a read or a write fails
/// the handshake at once with [`Socks5ConnectError::Net`], an interruption
/// included: the stream is then mid-handshake, to be closed.
pub async fn socks5_connect<V: ProxyIo>(
    io: Io<V>,
    handle: Handle,
    target: &Socks5Address,
    credentials: Option<&Socks5Credentials>,
) -> Result<(), Socks5ConnectError> {
    debug!("run socks5 connect handshake");

    trace!("offering method negotiation");
    io.write_owned(handle, socks5_greeting(credentials.is_some()))
        .await?;

    let [version, method] = socks5_read::<V, 2>(io, handle).await?;

    if version != VERSION {
        return Err(Socks5ConnectError::UnexpectedVersion(version));
    }

    match method {
        METHOD_NO_AUTH => {
            trace!("proxy selected no-auth");
        }
        METHOD_USER_PASS => {
            let Some(credentials) = credentials else {
                return Err(Socks5ConnectError::AuthRequired);
            };

            trace!("proxy selected username/password auth");
            io.write_owned(handle, credentials.encode()).await?;

            let [version, status] = socks5_read::<V, 2>(io, handle).await?;

            if version != AUTH_VERSION {
                return Err(Socks5ConnectError::UnexpectedAuthVersion(version));
            }

            if status != 0 {
                return Err(Socks5ConnectError::AuthRejected);
            }

            trace!("username/password auth accepted");
        }
        METHOD_NO_ACCEPTABLE => {
            return Err(Socks5ConnectError::NoAcceptableAuthMethod);
        }
        other => {
            return Err(Socks5ConnectError::UnsupportedAuthMethod(other));
        }
    }

    trace!("requesting connect to target");
    io.write_owned(handle, socks5_request(target)).await?;

    let [version, rep, _rsv, atyp] = socks5_read::<V, 4>(io, handle).await?;

    if version != VERSION {
        return Err(Socks5ConnectError::UnexpectedVersion(version));
    }

    if rep != 0 {
        return Err(match Socks5Reply::from_u8(rep) {
            Some(reply) => Socks5ConnectError::Reply(reply),
            None => Socks5ConnectError::UnknownReply(rep),
        });
    }

    let tail = match atyp {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let [len] = socks5_read::<V, 1>(io, handle).await?;
            len as usize + 2
        }
        other => {
            return Err(Socks5ConnectError::UnknownAddressType(other));
        }
    };

    socks5_skip(io, handle, tail).await?;

    debug!("socks5 tunnel established");
    Ok(())
}

/// `VER | NMETHODS | METHODS`: offer no-auth, plus username/password when
/// credentials are available.
fn socks5_greeting(user_pass: bool) -> Vec<u8> {
    if user_pass {
        vec![VERSION, 2, METHOD_NO_AUTH, METHOD_USER_PASS]
    } else {
        vec![VERSION, 1, METHOD_NO_AUTH]
    }
}

/// `VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT`.
fn socks5_request(target: &Socks5Address) -> Vec<u8> {
    let mut out = vec![VERSION, CMD_CONNECT, RSV];
    target.encode_into(&mut out);
    out
}

/// Reads and consumes the next `N` bytes, no more.
async fn socks5_read<V: ProxyIo, const N: usize>(
    io: Io<V>,
    handle: Handle,
) -> Result<[u8; N], Socks5ConnectError> {
    let bytes = io
        .read_until(handle, |mut view| {
            let bytes = <[u8; N]>::try_from(view.data().get(..N)?).ok()?;
            view.consume(N);
            Some(bytes)
        })
        .await?;

    Ok(bytes)
}

/// Consumes the next `n` bytes, no more, without looking at them.
async fn socks5_skip<V: ProxyIo>(
    io: Io<V>,
    handle: Handle,
    n: usize,
) -> Result<(), Socks5ConnectError> {
    io.read_until(handle, |mut view| {
        let whole = view.data().len() >= n;
        whole.then(|| view.consume(n))
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use io_free::{io::Io, net::NetError};
    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Proxy,
            script::{HANDLE, Step::*, run, script},
        },
        socks::v5::{
            address::Socks5Address, auth::Socks5Credentials, connect::*, message::Socks5Reply,
        },
    };

    const IO: Io<Proxy> = Io::new();

    const GREETING: &[u8] = &[0x05, 0x01, 0x00];

    const GREETING_USER_PASS: &[u8] = &[0x05, 0x02, 0x00, 0x02];

    const AUTH: &[u8] = &[
        0x01, 0x04, b'u', b's', b'e', b'r', 0x04, b'p', b'a', b's', b's',
    ];

    /// The `CONNECT` request to `example.com:993`.
    fn request() -> Vec<u8> {
        let mut request = vec![0x05, 0x01, 0x00, 0x03, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&993u16.to_be_bytes());
        request
    }

    fn target() -> Socks5Address {
        Socks5Address::new("example.com", 993).unwrap()
    }

    fn credentials() -> Socks5Credentials {
        Socks5Credentials::new("user", SecretString::from("pass")).unwrap()
    }

    #[test]
    fn no_auth_domain_reply_happy_path() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x03]),
            Read(&[0x03]),
            Read(&[b'a', b'b', b'c', 0x00, 0x50]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert!(run.unread.is_empty(), "unread: {:?}", run.unread);
    }

    #[test]
    fn user_pass_ipv4_reply_happy_path() {
        let target = Socks5Address::Ipv4([1, 2, 3, 4].into(), 25);
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x02]),
            Write(AUTH),
            Read(&[0x01, 0x00]),
            Write(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 25]),
            Read(&[0x05, 0x00, 0x00, 0x01]),
            Read(&[0, 0, 0, 0, 0, 0]),
        ];

        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        script(connect, &steps).unwrap();
    }

    #[test]
    fn server_requires_auth_without_credentials() {
        let steps = [Write(GREETING), Read(&[0x05, 0x02])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::AuthRequired),
            "got {err:?}"
        );
    }

    #[test]
    fn no_acceptable_method() {
        let steps = [Write(GREETING), Read(&[0x05, 0xFF])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::NoAcceptableAuthMethod),
            "got {err:?}"
        );
    }

    #[test]
    fn rejected_auth() {
        let target = target();
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x02]),
            Write(AUTH),
            Read(&[0x01, 0x01]),
        ];

        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        let err = script(connect, &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::AuthRejected),
            "got {err:?}"
        );
    }

    #[test]
    fn reply_failure_maps_to_reply_error() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x04, 0x00, 0x01]),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::Reply(Socks5Reply::HostUnreachable)),
            "got {err:?}"
        );
    }

    #[test]
    fn unexpected_version() {
        let steps = [Write(GREETING), Read(&[0x04, 0x00])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnexpectedVersion(0x04)),
            "got {err:?}"
        );
    }

    #[test]
    fn eof_in_method_selection_returns_eof() {
        let steps = [Write(GREETING), Read(b"")];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(matches!(err, Socks5ConnectError::Eof), "got {err:?}");
    }

    #[test]
    fn eof_in_reply_tail_returns_eof() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x01]),
            Read(b""),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(matches!(err, Socks5ConnectError::Eof), "got {err:?}");
    }

    /// A short bound address never opens the tunnel: the coroutine waits
    /// for the rest, and the stream ending first fails it.
    #[test]
    fn short_reply_tail_then_eof_returns_eof() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x01]),
            Read(&[0, 0]),
            Read(b""),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(matches!(err, Socks5ConnectError::Eof), "got {err:?}");
    }

    /// Messages split across reads, or several in one read, are framed by
    /// their lengths, not by the reads.
    #[test]
    fn messages_split_across_reads_complete() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05]),
            Read(&[0x00]),
            Write(&request),
            Read(&[0x05, 0x00]),
            Read(&[0x00, 0x03, 0x03, b'a']),
            Read(&[b'b', b'c', 0x00]),
            Read(&[0x50]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert!(run.unread.is_empty(), "unread: {:?}", run.unread);
    }

    /// The bytes the proxy relays right after its reply belong to the
    /// target: they stay unread for whatever runs next on the stream.
    #[test]
    fn bytes_past_the_reply_stay_unread() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[
                0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, b'*', b' ', b'O', b'K',
            ]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert_eq!(run.unread, b"* OK");
    }

    /// An IPv6 bound address is 16 bytes and a port, consumed whole.
    #[test]
    fn ipv6_reply_consumes_its_bound_address() {
        let request = request();
        let mut reply = vec![0x05, 0x00, 0x00, 0x04];
        reply.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        reply.extend_from_slice(&[0; 12]);
        reply.extend_from_slice(&[0x01, 0xbb, b'*']);
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&reply),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert_eq!(run.unread, b"*");
    }

    #[test]
    fn unknown_address_type() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        let err = run.output.unwrap_err();
        assert!(
            matches!(err, Socks5ConnectError::UnknownAddressType(0x02)),
            "got {err:?}"
        );
        assert_eq!(run.unread, [0, 0, 0, 0, 0, 0]);
    }

    /// GSSAPI (`0x01`) was never offered.
    #[test]
    fn unsupported_auth_method() {
        let steps = [Write(GREETING), Read(&[0x05, 0x01])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnsupportedAuthMethod(0x01)),
            "got {err:?}"
        );
    }

    #[test]
    fn unexpected_auth_version() {
        let target = target();
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x02]),
            Write(AUTH),
            Read(&[0x05, 0x00]),
        ];

        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        let err = script(connect, &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnexpectedAuthVersion(0x05)),
            "got {err:?}"
        );
    }

    /// A reply code past `0x08`, the last RFC 1928 defines.
    #[test]
    fn unknown_reply() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x09, 0x00, 0x01]),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnknownReply(0x09)),
            "got {err:?}"
        );
    }

    /// A host failing a read ends the handshake at once with its error.
    #[test]
    fn failed_read_returns_net_error() {
        let steps = [Write(GREETING), Fail(NetError::Interrupted)];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::Net(NetError::Interrupted)),
            "got {err:?}"
        );
    }

    /// A failed write never waits for a reply.
    #[test]
    fn failed_write_returns_before_reading() {
        let steps = [Fail(NetError::TimedOut)];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::Net(NetError::TimedOut)),
            "got {err:?}"
        );
    }
}
