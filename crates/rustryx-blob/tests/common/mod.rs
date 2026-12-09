//! Helpers shared by the integration tests. Each test binary compiles its own copy,
//! so items one binary does not use are expected.
#![allow(dead_code)]

use bytes::Bytes;

/// Deterministic content: byte `i` of the stream. Lets a test check any range of a
/// large object without keeping the object in memory.
pub fn byte_at(index: u64) -> u8 {
    u8::try_from(index % 251).unwrap_or(0)
}

/// `len` bytes of the stream starting at `offset`.
pub fn pattern(offset: u64, len: usize) -> Bytes {
    Bytes::from(
        (0..len as u64)
            .map(|i| byte_at(offset + i))
            .collect::<Vec<u8>>(),
    )
}

/// Resident set size of this process in KiB.
///
/// `/proc` where it exists, `ps` elsewhere (macOS has no `/proc`). Page cache of
/// files written by the test is not part of RSS, which is the point of the check.
pub fn rss_kib() -> u64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        let line = status.lines().find(|line| line.starts_with("VmRSS:"));
        if let Some(kib) = line.and_then(|l| l.split_whitespace().nth(1)) {
            return kib.parse().unwrap_or(0);
        }
    }
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps must be runnable to measure RSS");
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("ps printed an RSS number")
}

/// A disk probe that reports whatever the test says, for the free space floor.
pub struct FakeDisk {
    total: std::sync::atomic::AtomicU64,
    free: std::sync::atomic::AtomicU64,
    failing: std::sync::atomic::AtomicBool,
}

impl FakeDisk {
    pub fn new(total: u64, free: u64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            total: total.into(),
            free: free.into(),
            failing: false.into(),
        })
    }

    pub fn set_free(&self, free: u64) {
        self.free.store(free, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn fail(&self, failing: bool) {
        self.failing
            .store(failing, std::sync::atomic::Ordering::SeqCst);
    }
}

impl rustryx_blob::DiskProbe for FakeDisk {
    fn usage(&self, _path: &std::path::Path) -> std::io::Result<rustryx_blob::DiskUsage> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.failing.load(SeqCst) {
            return Err(std::io::Error::other("probe failure injected"));
        }
        Ok(rustryx_blob::DiskUsage {
            total_bytes: self.total.load(SeqCst),
            free_bytes: self.free.load(SeqCst),
        })
    }
}

/// The container network named by `RUSTRYX_IT_NETWORK`, or `None`: then a test uses the port
/// the runtime publishes. Same rule as `rustryx_testkit::relay`, which this crate may not
/// depend on.
pub fn it_network() -> Option<String> {
    std::env::var("RUSTRYX_IT_NETWORK")
        .ok()
        .filter(|name| !name.trim().is_empty())
}

/// Listens on `127.0.0.1` and forwards every connection to `target` until the process ends;
/// returns the local port. A copy of `rustryx_testkit::relay::tcp_relay`.
pub fn tcp_relay(target: std::net::SocketAddr) -> u16 {
    use std::io;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::thread;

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
