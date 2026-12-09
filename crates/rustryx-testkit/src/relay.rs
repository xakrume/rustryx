//! A TCP relay on `127.0.0.1` for integration tests whose containers publish no reachable
//! port.
//!
//! A runner that runs testcontainers on podman inside an unprivileged system container has
//! no working port publishing, but it can reach the container network directly. When
//! `RUSTRYX_IT_NETWORK` names that network, a test starts its container there and reaches it
//! through [`tcp_relay`]: the client still talks to `127.0.0.1`, so TLS names in the test
//! certificates and `NO_PROXY=127.0.0.1` keep working.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;

/// The variable that names the container network the tests reach directly.
pub const IT_NETWORK_VAR: &str = "RUSTRYX_IT_NETWORK";

/// The container network named by `RUSTRYX_IT_NETWORK`, or `None` when unset or empty: then
/// tests use the port the runtime publishes on the host.
#[must_use]
pub fn it_network() -> Option<String> {
    std::env::var(IT_NETWORK_VAR)
        .ok()
        .filter(|name| !name.trim().is_empty())
}

/// Listens on `127.0.0.1` and forwards every connection to `target` until the process ends.
/// Returns the local port.
///
/// A connection to a target that does not answer is accepted and closed at once, so a
/// stopped container looks to the client like a server that drops the connection.
///
/// # Panics
///
/// When no local port can be bound: the test cannot run without one.
#[must_use]
#[allow(clippy::expect_used)]
pub fn tcp_relay(target: SocketAddr) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a local relay port");
    let port = listener.local_addr().expect("relay address").port();
    thread::spawn(move || {
        for inbound in listener.incoming().flatten() {
            thread::spawn(move || {
                if let Ok(outbound) = TcpStream::connect(target) {
                    let _ = pipe(inbound, outbound);
                }
            });
        }
    });
    port
}

/// Copies both directions until each side closes, then shuts the other side's write half.
fn pipe(client: TcpStream, server: TcpStream) -> io::Result<()> {
    let mut client_read = client.try_clone()?;
    let mut server_write = server.try_clone()?;
    let upstream = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut server_write);
        let _ = server_write.shutdown(Shutdown::Write);
    });
    let (mut server_read, mut client_write) = (server, client);
    let _ = io::copy(&mut server_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = upstream.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn bytes_pass_both_ways_through_the_relay() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = echo.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });
        let port = tcp_relay(target);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.write_all(b"hello").unwrap();
        let mut back = String::new();
        client.read_to_string(&mut back).unwrap();
        assert_eq!(back, "hello");
    }

    #[test]
    fn a_target_that_does_not_answer_closes_the_client_connection() {
        let gone = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = gone.local_addr().unwrap();
        drop(gone);
        let port = tcp_relay(target);
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut buf = Vec::new();
        let read = client.read_to_end(&mut buf);
        assert!(
            matches!(read, Ok(0)) || read.is_err(),
            "the relay closes the connection: {read:?}"
        );
    }
}
