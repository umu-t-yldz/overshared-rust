//! TCP port reachability checks.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Returns true if a TCP connection to `host:port` succeeds within `timeout`.
pub fn is_port_open(host: &str, port: u16, timeout: Duration) -> bool {
    let addr = format!("{}:{}", host, port);
    match addr.to_socket_addrs() {
        Ok(mut addrs) => {
            // Try each resolved address until one connects.
            addrs.any(|sa| TcpStream::connect_timeout(&sa, timeout).is_ok())
        }
        Err(_) => false,
    }
}
