#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-proxy
//!
//! I/O-free proxy client coroutines on [io-free](io_free). A proxy
//! handshake is an `async fn` asking its host to read and write a stream
//! the host already opened to the proxy, instead of performing I/O itself:
//! the caller owns the socket and pumps the coroutine, whatever the runtime
//! (blocking, async, in-memory tests). The `client` feature gates the
//! coroutines, which each protocol feature implies, and the `std` feature
//! ships a ready-made std-blocking pump for callers who just want a
//! tunnelled socket.
//!
//! ## Scope
//!
//! Client-side tunnelling only, enough to carry an arbitrary TCP connection
//! (IMAP, SMTP, HTTP, ...) through a proxy:
//!
//! - [`socks`]: SOCKS5 `CONNECT` ([RFC 1928] + [RFC 1929]), behind the
//!   `socks5` feature. The proxy resolves the target hostname (socks5h
//!   semantics).
//! - [`http`]: HTTP `CONNECT` tunnelling ([RFC 9110 §9.3.6]), behind the
//!   `http` feature. `CONNECT` exists only to establish a proxy tunnel, so
//!   it lives here rather than in a general HTTP crate.
//!
//! `BIND`, `UDP ASSOCIATE`, plaintext HTTP forward proxying and the server
//! side of either protocol are out of scope.
//!
//! ## Layout
//!
//! One module per protocol, each behind a cargo feature, versioned from
//! within (`socks::v5`) so a future SOCKS4 or protocol revision slots in
//! alongside. [`coroutine`] spans them and holds the vocabulary and the
//! capability the handshakes ask; [`client`] holds the token, the handle
//! and the error a pump uses, and the std-blocking pump itself (`std`
//! feature).
//!
//! ## The coroutine contract
//!
//! Every handshake is an `async fn` taking a vocabulary token
//! ([`io_free::io::Io`]) and the handle of a stream open to the proxy
//! ([`io_free::net::Handle`]), bounded by [`coroutine::ProxyIo`]: it asks
//! io-free's [`NetRead`](io_free::net::NetRead) and
//! [`NetWrite`](io_free::net::NetWrite) only, the connect to the proxy and
//! any TLS on the tunnel being the host's. It consumes exactly the bytes of
//! the handshake: SOCKS5 its length-framed messages by their length, HTTP
//! `CONNECT` its response head up to the blank line, so the bytes past the
//! handshake stay unread in the host's buffer, the target's first byte
//! first. A host whose buffer does not outlive the handshake, such as the
//! std pump handing a socket back, reads one byte per read, so the socket
//! itself is left exactly at the start of the tunnel. A stream ending
//! before the handshake completes fails it with the protocol's `Eof` error.
//!
//! ## Conventions
//!
//! The conventions every Pimalaya repository shares are described in the
//! org
//! [ARCHITECTURE](https://github.com/pimalaya/.github/blob/master/ARCHITECTURE.md)
//! and
//! [GUIDELINES](https://github.com/pimalaya/.github/blob/master/GUIDELINES.md);
//! this crate's own deviations and its build matrix live in
//! CONTRIBUTING.md, and its living spec and history in the cairn/ folder.
//! Logging follows the library rules: debug marks the lifecycle points,
//! trace carries the data; credentials never reach the logs.
//!
//! A runnable example driving the SOCKS5 handshake lives in examples/.
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929
//! [RFC 9110 §9.3.6]: https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6

#[cfg(feature = "client")]
#[cfg_attr(any(feature = "socks5", feature = "http"), macro_use)]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod coroutine;
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub mod http;
#[cfg(feature = "socks5")]
#[cfg_attr(docsrs, doc(cfg(feature = "socks5")))]
pub mod socks;
