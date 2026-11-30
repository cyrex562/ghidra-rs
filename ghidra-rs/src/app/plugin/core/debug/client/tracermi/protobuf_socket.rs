use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// How often a thread blocked in [`ProtobufSocket::recv`] re-checks whether the socket was
/// closed. `TcpStream::shutdown` wakes a blocked reader on Unix but not on Windows (Winsock
/// leaves the pending `recv` waiting until the peer closes), so `recv` polls instead.
const CLOSE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// A framed socket for sending and receiving length-prefixed protobuf messages.
///
/// Each message is preceded by a 4-byte big-endian length field. The type
/// parameter `T` represents the message type; callers supply encoder and decoder
/// functions to keep framing logic independent of any particular protobuf library.
///
/// Ported from `ghidra.app.plugin.core.debug.client.tracermi.ProtobufSocket`.
/// In the Java version, this uses `SocketChannel` and works with protobuf's
/// `AbstractMessage`. The Rust equivalent uses `TcpStream` with generic
/// encoder/decoder functions.
///
/// Like Java's separate `synchronized (lenSend)` / `synchronized (lenRecv)` blocks, sending and
/// receiving are serialized by two *independent* locks, so one thread may block in
/// [`recv`](Self::recv) (as `RmiReplyHandlerThread` does) while another [`send`](Self::send)s.
/// Both go through `&TcpStream`, which implements `Read` and `Write`.
pub struct ProtobufSocket<T: Send> {
    stream: TcpStream,
    send_lock: Mutex<()>,
    recv_lock: Mutex<()>,
    closed: AtomicBool,
    encoder: Box<dyn Fn(&T) -> Vec<u8> + Send + Sync>,
    decoder: Box<dyn Fn(&[u8]) -> io::Result<T> + Send + Sync>,
}

impl<T: Send + 'static> ProtobufSocket<T> {
    /// Creates a new [`ProtobufSocket`] wrapping a `TcpStream`.
    ///
    /// # Arguments
    ///
    /// * `stream` - The underlying TCP connection.
    /// * `encoder` - Function that serializes a message `T` to bytes.
    /// * `decoder` - Function that deserializes bytes back to a message `T`.
    pub fn new(
        stream: TcpStream,
        encoder: impl Fn(&T) -> Vec<u8> + Send + Sync + 'static,
        decoder: impl Fn(&[u8]) -> io::Result<T> + Send + Sync + 'static,
    ) -> Self {
        // Best effort: without a timeout a blocked `recv` is only woken by `close` where the
        // platform's `shutdown` interrupts pending reads.
        let _ = stream.set_read_timeout(Some(CLOSE_POLL_INTERVAL));
        Self {
            stream,
            send_lock: Mutex::new(()),
            recv_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
            encoder: Box::new(encoder),
            decoder: Box::new(decoder),
        }
    }

    /// Sends a message as a length-prefixed frame.
    ///
    /// The frame format is:
    /// - 4 bytes: big-endian length of the payload
    /// - N bytes: the encoded message payload
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if writing to the socket fails.
    pub fn send(&self, msg: &T) -> io::Result<()> {
        let bytes = (self.encoder)(msg);
        let len = (bytes.len() as u32).to_be_bytes();
        let _guard = self.send_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut stream = &self.stream;
        stream.write_all(&len)?;
        stream.write_all(&bytes)
    }

    /// Receives and decodes a length-prefixed message.
    ///
    /// Reads a 4-byte big-endian length, allocates an exact-size buffer,
    /// reads the payload, then calls the decoder.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if reading from the socket fails or if decoding fails.
    pub fn recv(&self) -> io::Result<T> {
        let _guard = self.recv_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut len_buf = [0u8; 4];
        self.read_full(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        self.read_full(&mut buf)?;
        (self.decoder)(&buf)
    }

    /// `read_exact` that keeps waiting across read timeouts until the socket is closed.
    fn read_full(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut stream = &self.stream;
        let mut filled = 0;
        while filled < buf.len() {
            match stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    ))
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
                {
                    if self.closed.load(Ordering::Acquire) {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "ProtobufSocket closed",
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Closes the socket connection.
    ///
    /// Catches any errors during closure and logs them; does not propagate
    /// the error, matching the Java behavior. Closing also wakes a thread blocked in
    /// [`recv`](Self::recv) (on Unix via `shutdown`, everywhere via the poll interval), which
    /// then fails with an I/O error.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if self.stream.shutdown(std::net::Shutdown::Both).is_err() {
            crate::util::msg::Msg::error("ProtobufSocket", &"Unable to close ProtobufSocket");
        }
    }

    /// Returns the remote address of the connected peer, or `None` on error.
    ///
    /// This mirrors the Java `getRemoteAddress()` behavior, returning `None`
    /// instead of null when the address cannot be retrieved.
    pub fn get_remote_address(&self) -> Option<String> {
        self.stream.peer_addr().ok().map(|addr| addr.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn identity_encoder(msg: &Vec<u8>) -> Vec<u8> {
        msg.clone()
    }

    fn identity_decoder(buf: &[u8]) -> io::Result<Vec<u8>> {
        Ok(buf.to_vec())
    }

    #[test]
    fn send_recv_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            ProtobufSocket::new(conn, identity_encoder, identity_decoder)
                .recv()
                .unwrap()
        });

        let stream = TcpStream::connect(addr).unwrap();
        let client = ProtobufSocket::new(stream, identity_encoder, identity_decoder);
        let message = b"hello protobuf".to_vec();
        client.send(&message).unwrap();

        let received = server.join().unwrap();
        assert_eq!(received, message);
    }

    #[test]
    fn framing_uses_four_byte_big_endian_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut header = [0u8; 4];
            conn.read_exact(&mut header).unwrap();
            u32::from_be_bytes(header)
        });

        let stream = TcpStream::connect(addr).unwrap();
        let client: ProtobufSocket<Vec<u8>> =
            ProtobufSocket::new(stream, identity_encoder, identity_decoder);
        let message = b"test".to_vec();
        client.send(&message).unwrap();

        let length_header = server.join().unwrap();
        assert_eq!(length_header, 4u32);
    }

    #[test]
    fn close_wakes_a_thread_blocked_in_recv() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        // The peer stays connected and silent, so only `close` can end the blocked read.
        let (_peer, _) = listener.accept().unwrap();
        let socket = Arc::new(ProtobufSocket::new(stream, identity_encoder, identity_decoder));

        let reader = {
            let socket = Arc::clone(&socket);
            thread::spawn(move || socket.recv())
        };
        thread::sleep(Duration::from_millis(200));
        let closed_at = Instant::now();
        socket.close();
        let result = reader.join().unwrap();
        assert!(result.is_err());
        assert!(closed_at.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn empty_message_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            ProtobufSocket::new(conn, identity_encoder, identity_decoder)
                .recv()
                .unwrap()
        });

        let stream = TcpStream::connect(addr).unwrap();
        let client = ProtobufSocket::new(stream, identity_encoder, identity_decoder);
        client.send(&vec![]).unwrap();

        let received = server.join().unwrap();
        assert!(received.is_empty());
    }

    #[test]
    fn get_remote_address_returns_peer_address() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            ProtobufSocket::new(conn, identity_encoder, identity_decoder)
        });

        let stream = TcpStream::connect(addr).unwrap();
        let client = ProtobufSocket::new(stream, identity_encoder, identity_decoder);

        let server_sock = server.join().unwrap();
        let addr_opt = server_sock.get_remote_address();

        assert!(addr_opt.is_some());
        let addr_str = addr_opt.unwrap();
        assert!(addr_str.contains("127.0.0.1"));
    }

    #[test]
    fn close_does_not_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            ProtobufSocket::new(conn, identity_encoder, identity_decoder)
        });

        let stream = TcpStream::connect(addr).unwrap();
        let client = ProtobufSocket::new(stream, identity_encoder, identity_decoder);

        client.close();

        let _server_sock = server.join().unwrap();
    }

    #[test]
    fn multiple_messages_round_trip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let sock = ProtobufSocket::new(conn, identity_encoder, identity_decoder);
            let a = sock.recv().unwrap();
            let b = sock.recv().unwrap();
            (a, b)
        });

        let stream = TcpStream::connect(addr).unwrap();
        let client = ProtobufSocket::new(stream, identity_encoder, identity_decoder);
        client.send(&b"first".to_vec()).unwrap();
        client.send(&b"second".to_vec()).unwrap();

        let (a, b) = server.join().unwrap();
        assert_eq!(a, b"first".to_vec());
        assert_eq!(b, b"second".to_vec());
    }

    /// A thread blocked in `recv` must not stop another thread from sending (Java guards the
    /// two directions with separate locks).
    #[test]
    fn send_proceeds_while_another_thread_is_blocked_in_recv() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let (peer, _) = listener.accept().unwrap();

        let sock = std::sync::Arc::new(ProtobufSocket::new(
            stream,
            identity_encoder,
            identity_decoder,
        ));
        let receiver = {
            let sock = sock.clone();
            thread::spawn(move || sock.recv().unwrap())
        };
        // Give the receiver time to block inside recv.
        thread::sleep(std::time::Duration::from_millis(50));
        sock.send(&b"ping".to_vec()).unwrap();

        let peer = ProtobufSocket::new(peer, identity_encoder, identity_decoder);
        assert_eq!(peer.recv().unwrap(), b"ping".to_vec());
        peer.send(&b"pong".to_vec()).unwrap();
        assert_eq!(receiver.join().unwrap(), b"pong".to_vec());
    }
}
