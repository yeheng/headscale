//! The bridge between hyper's IO traits and tokio's.
//!
//! The Noise record layer is written against tokio's `AsyncRead` and
//! `AsyncWrite`, because that is what a `TcpStream` speaks. The connection
//! hyper hands over after the `/ts2021` upgrade, on the other hand, speaks
//! hyper's own `Read` and `Write` (`hyper::upgrade::Upgraded`).
//!
//! This module is the adapter between the two. It is written with the safe
//! part of hyper's read API only: `ReadBufCursor::put_slice` and
//! `ReadBuf::filled`, never `as_mut`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Wraps an IO that speaks hyper's traits so it speaks tokio's.
#[derive(Debug)]
pub struct HyperIo<T> {
    inner: T,
    scratch: Vec<u8>,
}

/// The size of the scratch buffer the reads go through.
const SCRATCH_LEN: usize = 16 * 1024;

impl<T> HyperIo<T> {
    /// Wraps an IO.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            scratch: vec![0u8; SCRATCH_LEN],
        }
    }

    /// The wrapped IO.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: hyper::rt::Read + Unpin> tokio::io::AsyncRead for HyperIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let wanted = buf.remaining().min(this.scratch.len());
        let mut read_buf = hyper::rt::ReadBuf::new(&mut this.scratch[..wanted]);
        match Pin::new(&mut this.inner).poll_read(cx, read_buf.unfilled()) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(filled);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: hyper::rt::Write + Unpin> tokio::io::AsyncWrite for HyperIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_adapter_carries_bytes() {
        let (client, server) = tokio::io::duplex(64);
        let mut server = HyperIo::new(hyper_util::rt::TokioIo::new(server));
        let mut client = client;

        tokio::spawn(async move {
            client.write_all(b"hello").await.expect("the write");
            client.flush().await.expect("the flush");
        });

        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).await.expect("the read");
        assert_eq!(&buf, b"hello");
    }
}
