//! A scripted host for tests: each request the coroutine asks must be the
//! next step of the script, writes checked byte for byte, reads answered
//! with canned bytes.
//!
//! A canned read larger than the free space of the buffer is handed over in
//! as many reads as it takes, the rest answering the next reads.
//!
//! Writes are compared as bytes, not as text: SOCKS5 is a binary protocol.

use core::{future::Future, pin::pin};

use alloc::{collections::VecDeque, format, string::String, vec::Vec};

use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    net::{Handle, NetError, NetRead, NetWrite},
    pump::{Pump, PumpState},
};

use crate::coroutine::{Proxy, ProxyOutput, ProxyYield};

/// The handle every scripted stream has.
pub(crate) const HANDLE: Handle = Handle(0);

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub(crate) enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning EOF.
    Read(&'a [u8]),
    /// The coroutine reads, every time from now on; the host hands these
    /// bytes each time. Ends the script.
    ReadForever(&'a [u8]),
    /// The coroutine asks a read or a write; the host fails it with this
    /// error.
    Fail(NetError),
}

/// What a scripted run gave.
#[derive(Debug)]
pub(crate) struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub(crate) fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// Runs `coroutine` against `steps`, then checks every step was asked,
/// telling the bytes left unread.
pub(crate) fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let mut scripted = Scripted::new(steps);
    let output = scripted.pump(coroutine);
    let unread = scripted.finish();

    Run { output, unread }
}

/// A scripted stream running coroutines one after the other, its read
/// buffer living as long as it does.
pub(crate) struct Scripted<'a> {
    buffer: ReadBuffer,
    steps: VecDeque<Step<'a>>,
    carry: Option<&'a [u8]>,
    forever: Option<&'a [u8]>,
}

impl<'a> Scripted<'a> {
    /// A stream answering `steps` in order.
    pub(crate) fn new(steps: &[Step<'a>]) -> Self {
        Self {
            buffer: ReadBuffer::new(4 * 1024, 1024 * 1024),
            steps: steps.iter().cloned().collect(),
            carry: None,
            forever: None,
        }
    }

    /// Runs `coroutine` to completion against the next steps.
    pub(crate) fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
        let Self {
            buffer,
            steps,
            carry,
            forever,
        } = self;

        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Proxy, _, _>::new(coroutine, buffer);

        loop {
            let (ask, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            let step = carry
                .take()
                .map(Step::Read)
                .or_else(|| forever.map(Step::ReadForever))
                .or_else(|| steps.pop_front());

            match (ask, step) {
                (ProxyYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
                (ProxyYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
                (ProxyYield::Write((_, written)), Some(Step::Write(expected))) => {
                    assert_eq!(written, expected, "unexpected write");
                    answer.reply(ProxyOutput::Write(Ok(())));
                }
                (ProxyYield::Read((handle, _)), Some(Step::Read(bytes))) => {
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);

                    if n < bytes.len() {
                        *carry = Some(&bytes[n..]);
                    }

                    answer.filled(handle, n);
                }
                (ProxyYield::Read((handle, _)), Some(Step::ReadForever(bytes))) => {
                    *forever = Some(bytes);

                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);
                    answer.filled(handle, n);
                }
                (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
            }
        }
    }

    /// Checks every step was asked, then tells the bytes left unread.
    ///
    /// A script ending on [`Step::ReadForever`] is asked whole by
    /// definition.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.forever.is_none() {
            let carried = self.carry.map_or(0, <[u8]>::len);
            assert_eq!(0, carried, "canned bytes never read");
            let left: Vec<_> = self.steps.into_iter().collect();
            assert!(left.is_empty(), "steps never asked: {left:?}");
        }

        self.buffer.view(HANDLE).data().to_vec()
    }
}

fn describe(ask: ProxyYield) -> String {
    match ask {
        ProxyYield::Write((_, bytes)) => format!("Write({bytes:?})"),
        ProxyYield::Read(_) => String::from("Read"),
    }
}
