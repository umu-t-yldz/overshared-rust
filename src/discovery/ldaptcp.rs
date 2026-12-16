//! Minimal synchronous LDAP transport over TCP: connect, send a request, read one response
//! LDAPMessage at a time. Pairs with [`super::ldapwire`] (encode/decode); a GSS security layer
//! will later wrap the bytes this moves. Sync (std::net) to match the rayon scan model.

use super::ldapwire::{
    self, parse_message, SearchEntry, OP_SEARCH_RESULT_DONE, OP_SEARCH_RESULT_ENTRY,
};
use anyhow::{bail, Context};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// A plaintext LDAP connection with a per-request message-id counter.
pub struct LdapTcp {
    stream: TcpStream,
    next_id: i64,
}

impl LdapTcp {
    /// Connect to the first resolved address that accepts within `timeout`.
    pub fn connect(host: &str, port: u16, timeout: Duration) -> anyhow::Result<Self> {
        let addr = format!("{host}:{port}");
        let mut last: Option<std::io::Error> = None;
        for sa in std::net::ToSocketAddrs::to_socket_addrs(&addr)
            .with_context(|| format!("resolve {addr}"))?
        {
            match TcpStream::connect_timeout(&sa, timeout) {
                Ok(s) => {
                    s.set_read_timeout(Some(timeout))?;
                    s.set_write_timeout(Some(timeout))?;
                    return Ok(Self {
                        stream: s,
                        next_id: 1,
                    });
                }
                Err(e) => last = Some(e),
            }
        }
        match last {
            Some(e) => Err(e).with_context(|| format!("connect {addr}")),
            None => bail!("connect {addr}: no address resolved"),
        }
    }

    /// Wrap `op` in an LDAPMessage with the next id, send it, and return that id.
    fn send(&mut self, op: &[u8]) -> anyhow::Result<i64> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = ldapwire::ldap_message(id, op);
        self.stream.write_all(&msg)?;
        self.stream.flush()?;
        Ok(id)
    }

    /// Read exactly one LDAPMessage: the outer SEQUENCE tag + definite length, then the content.
    fn read_message(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut head = [0u8; 2];
        self.stream.read_exact(&mut head)?;
        if head[0] != 0x30 {
            bail!("expected LDAPMessage SEQUENCE tag 0x30, got {:#x}", head[0]);
        }
        let mut buf = vec![head[0], head[1]];
        let content_len = if head[1] < 0x80 {
            head[1] as usize
        } else {
            let n = (head[1] & 0x7f) as usize;
            if n == 0 || n > 4 {
                bail!("unsupported LDAP length form ({n} length bytes)");
            }
            let mut lb = vec![0u8; n];
            self.stream.read_exact(&mut lb)?;
            buf.extend_from_slice(&lb);
            let mut len = 0usize;
            for b in lb {
                len = (len << 8) | b as usize;
            }
            len
        };
        let mut content = vec![0u8; content_len];
        self.stream.read_exact(&mut content)?;
        buf.extend_from_slice(&content);
        Ok(buf)
    }

    /// Anonymous simple bind (empty DN + empty password). The rootDSE is readable this way even on
    /// a DC that requires signing for authenticated binds.
    pub fn bind_anonymous(&mut self) -> anyhow::Result<()> {
        let id = self.send(&ldapwire::bind_request_simple("", ""))?;
        let raw = self.read_message()?;
        let msg = parse_message(&raw)?;
        if msg.message_id as i64 != id {
            bail!("bind response id mismatch ({} != {id})", msg.message_id);
        }
        let br = ldapwire::parse_bind_response(msg.content)?;
        if br.result_code != 0 {
            bail!(
                "anonymous bind failed: result {} ({})",
                br.result_code,
                br.diagnostic
            );
        }
        Ok(())
    }

    /// Send a searchRequest and collect every searchResultEntry until searchResultDone.
    pub fn search(
        &mut self,
        base: &str,
        scope: u8,
        size_limit: i64,
        filter: &[u8],
        attrs: &[&str],
    ) -> anyhow::Result<Vec<SearchEntry>> {
        let id = self.send(&ldapwire::search_request(
            base, scope, size_limit, filter, attrs,
        ))?;
        let mut out = Vec::new();
        loop {
            let raw = self.read_message()?;
            let msg = parse_message(&raw)?;
            if msg.message_id as i64 != id {
                continue;
            }
            if msg.op_tag == OP_SEARCH_RESULT_ENTRY {
                out.push(ldapwire::parse_search_entry(msg.content)?);
            } else if msg.op_tag == OP_SEARCH_RESULT_DONE {
                let rc = ldapwire::parse_result_code(msg.content)?;
                if rc != 0 {
                    bail!("search failed: result {rc}");
                }
                break;
            }
            // searchResultReference and other ops: ignored.
        }
        Ok(out)
    }

    /// Best-effort unbind (fire-and-forget).
    pub fn unbind(&mut self) {
        let _ = self.send(&ldapwire::unbind_request());
    }
}
