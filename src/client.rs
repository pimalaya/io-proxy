//! # Proxy client
//!
//! What a pump of the handshakes needs (`client` feature): the vocabulary
//! token [`IO`], the handle [`HANDLE`] and the error [`ProxyClientError`]
//! gathering the failures of every handshake. Under the `std` feature,
//! [`run`] is the standard, blocking pump driving a handshake over any
//! `Read + Write` stream already connected to the proxy.
//!
//! On success the stream is a live tunnel to the target, positioned at its
//! first byte, ready for the caller's TLS handshake or plaintext protocol.
//!
//! ```no_run
//! # #[cfg(all(feature = "std", feature = "socks5"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::net::TcpStream;
//!
//! use io_proxy::{
//!     client::{HANDLE, IO, run},
//!     socks::v5::{address::Socks5Address, connect::socks5_connect},
//! };
//!
//! let mut tcp = TcpStream::connect("127.0.0.1:1080")?;
//! let target = Socks5Address::new("imap.example.org", 993)?;
//! run(&mut tcp, socks5_connect(IO, HANDLE, &target, None))?;
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "std", feature = "socks5")))]
//! # fn main() {}
//! ```

use core::{error::Error, fmt};
#[cfg(feature = "std")]
use core::{
    future::Future,
    pin::{Pin, pin},
};
#[cfg(feature = "std")]
use std::io::{self, Read, Write};

#[cfg(feature = "std")]
use io_free::{
    buffer::ReadBuffer,
    net::{NetError, NetRead, NetWrite},
    pump::{Pump, PumpState},
};
use io_free::{io::Io, net::Handle};

use crate::coroutine::Proxy;
#[cfg(feature = "std")]
use crate::coroutine::{ProxyOutput, ProxyYield};
#[cfg(feature = "http")]
use crate::http::connect::HttpConnectError;
#[cfg(feature = "socks5")]
use crate::socks::v5::connect::Socks5ConnectError;

/// Errors returned by a pump of the handshakes.
#[derive(Debug)]
pub enum ProxyClientError {
    /// The SOCKS5 handshake failed.
    #[cfg(feature = "socks5")]
    Socks5(Socks5ConnectError),
    /// The HTTP `CONNECT` handshake failed.
    #[cfg(feature = "http")]
    Http(HttpConnectError),
}

impl ProxyClientError {
    /// The handshake error this one forwards, message and source alike.
    fn inner(&self) -> &(dyn Error + 'static) {
        match *self {
            #[cfg(feature = "socks5")]
            Self::Socks5(ref err) => err,
            #[cfg(feature = "http")]
            Self::Http(ref err) => err,
        }
    }
}

impl fmt::Display for ProxyClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.inner(), f)
    }
}

impl Error for ProxyClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.inner().source()
    }
}

#[cfg(feature = "socks5")]
impl From<Socks5ConnectError> for ProxyClientError {
    fn from(err: Socks5ConnectError) -> Self {
        Self::Socks5(err)
    }
}

#[cfg(feature = "http")]
impl From<HttpConnectError> for ProxyClientError {
    fn from(err: HttpConnectError) -> Self {
        Self::Http(err)
    }
}

/// The vocabulary token the handshakes run with under [`run`].
pub const IO: Io<Proxy> = Io::new();

/// The handle of the one stream [`run`] answers.
pub const HANDLE: Handle = Handle(0);

/// Largest buffer the std pump grows to: twice the bound of an HTTP
/// `CONNECT` response head, so that a head too large fails in its
/// coroutine before the buffer is full.
#[cfg(feature = "std")]
const READ_BUFFER_LIMIT: usize = 2 * 64 * 1024;

/// Initial size of the std pump's buffer, a SOCKS5 reply's largest
/// message and then some.
#[cfg(feature = "std")]
const READ_BUFFER_SIZE: usize = 512;

/// Drives a handshake against `stream`, already connected to the proxy,
/// until it completes.
///
/// Every request is answered with `stream`, whatever its handle: pass
/// [`HANDLE`]. Each read takes one byte, so that on return the stream holds
/// every byte past the handshake, the tunnel's first byte first; an
/// interrupted read or write (`ErrorKind::Interrupted`) is tried again, any
/// other failure is answered to the coroutine, its error kept whole as the
/// source of [`NetError::Failed`].
///
/// The coroutines read with no deadline of their own: bound the stream's
/// reads and writes (`TcpStream::set_read_timeout` and
/// `set_write_timeout`), or a silent proxy holds the handshake for ever. A
/// bound passing is such a failure: the `io::Error` (`TimedOut`, or
/// `WouldBlock` on Unix) sits in the source chain of the handshake's `Net`
/// error, where a caller tells a timeout from another failure.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub fn run<S, F, T, E>(stream: &mut S, coroutine: F) -> Result<T, ProxyClientError>
where
    S: Read + Write + ?Sized,
    F: Future<Output = Result<T, E>>,
    ProxyClientError: From<E>,
{
    let coroutine = pin!(coroutine);
    Ok(pump(stream, coroutine)?)
}

/// Runs a coroutine to completion, its reads and writes answered with
/// `stream`.
///
/// The coroutine comes behind a trait object, so this loop compiles once
/// per stream and output type, not once per handshake.
#[cfg(feature = "std")]
fn pump<S, O>(stream: &mut S, coroutine: Pin<&mut dyn Future<Output = O>>) -> O
where
    S: Read + Write + ?Sized,
{
    let mut buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
    let mut pump = Pump::<Proxy, _, _>::new(coroutine, &mut buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ProxyYield::Read((handle, _)),
                mut answer,
            } => match answer.spare(handle) {
                Ok(spare) => match read_one(stream, spare) {
                    Ok(n) => answer.filled(handle, n),
                    Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                },
                Err(err) => answer.fail::<NetRead>(err.into()),
            },
            PumpState::Yielded {
                request: ProxyYield::Write((_, bytes)),
                answer,
            } => match stream.write_all(&bytes) {
                Ok(()) => answer.reply(ProxyOutput::Write(Ok(()))),
                Err(err) => answer.fail::<NetWrite>(NetError::failed(err)),
            },
            PumpState::Complete(output) => break output,
        }
    }
}

/// Reads one byte into `spare`, none meaning the end of the stream, trying
/// again when interrupted.
#[cfg(feature = "std")]
fn read_one<S: Read + ?Sized>(stream: &mut S, spare: &mut [u8]) -> io::Result<usize> {
    loop {
        match stream.read(&mut spare[..1]) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            read => return read,
        }
    }
}

#[cfg(all(test, feature = "std", feature = "socks5"))]
mod socks5_tests {
    use std::{
        io::{self, Cursor, Read, Write},
        vec::Vec,
    };

    use io_free::net::NetError;

    use crate::{
        client::*,
        socks::v5::{
            address::Socks5Address,
            connect::{Socks5ConnectError, socks5_connect},
        },
    };

    /// A fake proxy: hands out `to_read` on reads, records writes, and
    /// fails its first `interrupts` reads as interrupted.
    struct Fake {
        to_read: Cursor<Vec<u8>>,
        written: Vec<u8>,
        interrupts: usize,
    }

    impl Fake {
        fn new(to_read: Vec<u8>) -> Self {
            Self {
                to_read: Cursor::new(to_read),
                written: Vec::new(),
                interrupts: 0,
            }
        }
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupts > 0 {
                self.interrupts -= 1;
                return Err(io::ErrorKind::Interrupted.into());
            }

            self.to_read.read(buf)
        }
    }

    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn target() -> Socks5Address {
        Socks5Address::new("example.com", 993).unwrap()
    }

    #[test]
    fn drives_handshake_and_leaves_tunnel_bytes() {
        let mut server = vec![0x05, 0x00];
        server.extend_from_slice(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        server.push(0xAB);

        let mut fake = Fake::new(server);
        run(&mut fake, socks5_connect(IO, HANDLE, &target(), None)).unwrap();

        assert_eq!(&fake.written[..3], [0x05, 0x01, 0x00]);

        let mut rest = Vec::new();
        fake.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [0xAB]);
    }

    #[test]
    fn end_of_stream_surfaces_as_eof() {
        let server = vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x01];

        let mut fake = Fake::new(server);
        let err = run(&mut fake, socks5_connect(IO, HANDLE, &target(), None)).unwrap_err();

        assert!(
            matches!(&err, ProxyClientError::Socks5(Socks5ConnectError::Eof)),
            "got {err:?}"
        );
    }

    /// An interrupted read is tried again, as `read_exact` did.
    #[test]
    fn interrupted_read_is_tried_again() {
        let mut server = vec![0x05, 0x00];
        server.extend_from_slice(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let mut fake = Fake::new(server);
        fake.interrupts = 2;
        run(&mut fake, socks5_connect(IO, HANDLE, &target(), None)).unwrap();
    }

    /// A failing stream reaches the caller with its I/O error whole, in the
    /// source chain: a socket timeout, `TimedOut` or `WouldBlock` by
    /// platform, stays readable there for pimalaya-stream's `timed_out`.
    #[test]
    fn stream_failure_keeps_its_io_error() {
        struct Broken(io::ErrorKind);

        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
        }

        impl Write for Broken {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let target = target();

        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let connect = socks5_connect(IO, HANDLE, &target, None);
            let err = run(&mut Broken(kind), connect).unwrap_err();

            let ProxyClientError::Socks5(Socks5ConnectError::Net(NetError::Failed(err))) = err
            else {
                panic!("got {err:?}");
            };
            let err = err.downcast_ref::<io::Error>().unwrap();
            assert_eq!(err.kind(), kind);
        }
    }
}

#[cfg(all(test, feature = "std", feature = "http"))]
mod http_tests {
    use std::{
        io::{self, Cursor, Read, Write},
        vec::Vec,
    };

    use crate::{
        client::*,
        http::connect::{HttpConnectError, http_connect},
    };

    struct Fake {
        to_read: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.to_read.read(buf)
        }
    }

    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn drives_connect_and_leaves_tunnel_bytes() {
        let mut server = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
        server.push(0xAB);

        let mut fake = Fake {
            to_read: Cursor::new(server),
            written: Vec::new(),
        };

        let connect = http_connect(IO, HANDLE, "imap.example.com", 993, None);
        run(&mut fake, connect).unwrap();

        assert!(fake.written.starts_with(b"CONNECT imap.example.com:993"));

        let mut rest = Vec::new();
        fake.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [0xAB]);
    }

    #[test]
    fn invalid_host_writes_nothing() {
        let mut fake = Fake {
            to_read: Cursor::new(Vec::new()),
            written: Vec::new(),
        };

        let connect = http_connect(IO, HANDLE, "h\r\nX-Injected: 1", 993, None);
        let err = run(&mut fake, connect).unwrap_err();

        assert!(
            matches!(err, ProxyClientError::Http(HttpConnectError::InvalidHost)),
            "got {err:?}"
        );
        assert!(fake.written.is_empty());
    }
}
