//! The proxy side of the coroutine core: the vocabulary the handshakes run
//! over, and the capability they ask of any other.
//!
//! The core itself (requests, vocabularies, driver, pump, buffers, layers)
//! lives in [io-free](io_free). Every handshake of this crate is an `async
//! fn` bounded by [`ProxyIo`], so it runs over any vocabulary holding
//! io-free's [`NetRead`] and [`NetWrite`]: [`Proxy`] for a host answering
//! those two only, as the std pump does, or an application's own vocabulary
//! declared with [`vocab!`](io_free::vocab!), embedding io-free's network
//! group for instance.
//!
//! The handshakes never connect: the host opens the stream to the proxy,
//! hands its handle to the handshake, and owns the tunnel once it
//! completes, to secure it or to speak the target's protocol over it.
//!
//! A handshake consumes exactly the bytes of its exchange, so the bytes past
//! it stay unread in the host's buffer for whatever runs next on the
//! stream. A host whose buffer dies with the handshake, such as one handing
//! the socket itself back, reads one byte per read: nothing past the
//! handshake ever leaves the socket.

#[cfg(all(test, any(feature = "socks5", feature = "http")))]
pub(crate) mod script;

use io_free::{
    net::{NetRead, NetWrite},
    vocab,
    vocab::Yields,
};

/// What every proxy handshake consumes: reads and writes on the stream the
/// host opened to the proxy.
pub trait ProxyIo: Yields<NetRead> + Yields<NetWrite> {}

impl<V: Yields<NetRead> + Yields<NetWrite>> ProxyIo for V {}

vocab! {
    Proxy, ProxyYield, ProxyOutput {
        Read(NetRead),
        Write(NetWrite),
    }
}

#[cfg(test)]
mod tests {
    use core::{fmt::Debug, marker::PhantomData};

    use io_free::net::NetError;

    use crate::coroutine::ProxyYield;

    /// Tells whether a concrete type implements [`Debug`]: a call to
    /// `probe.debug()`, `probe` a `&Probe<T>`, finds the method of
    /// [`ProbeDebug`] first when it applies, the one of [`ProbeOther`]
    /// otherwise (autoref specialization). A request or a handshake future
    /// printing would print the bytes it writes, credentials included.
    struct Probe<T: ?Sized>(PhantomData<T>);

    impl<T> Probe<T> {
        /// The probe of the type of the value it is given, for a type that
        /// has no name.
        #[cfg(any(feature = "socks5", feature = "http"))]
        fn of(_: &T) -> Self {
            Self(PhantomData)
        }
    }

    trait ProbeDebug {
        fn debug(&self) -> bool {
            true
        }
    }

    impl<T: ?Sized + Debug> ProbeDebug for Probe<T> {}

    trait ProbeOther {
        fn debug(&self) -> bool {
            false
        }
    }

    impl<T: ?Sized> ProbeOther for &Probe<T> {}

    #[test]
    fn yield_implements_no_debug() {
        let probe = &Probe::<NetError>(PhantomData);
        assert!(probe.debug());

        let probe = &Probe::<ProxyYield>(PhantomData);
        assert!(!probe.debug());
    }

    #[cfg(feature = "socks5")]
    #[test]
    fn socks5_connect_implements_no_debug() {
        use secrecy::SecretString;

        use crate::{
            client::{HANDLE, IO},
            socks::v5::{address::Socks5Address, auth::Socks5Credentials, connect::socks5_connect},
        };

        let target = Socks5Address::new("example.com", 993).unwrap();
        let credentials = Socks5Credentials::new("user", SecretString::from("pass")).unwrap();
        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));

        let probe = &Probe::of(&connect);
        assert!(!probe.debug());
    }

    #[cfg(feature = "http")]
    #[test]
    fn http_connect_implements_no_debug() {
        use secrecy::SecretString;

        use crate::{
            client::{HANDLE, IO},
            http::connect::{HttpCredentials, http_connect},
        };

        let credentials = HttpCredentials::new("user", SecretString::from("pass"));
        let connect = http_connect(IO, HANDLE, "example.com", 993, Some(&credentials));

        let probe = &Probe::of(&connect);
        assert!(!probe.debug());
    }
}
