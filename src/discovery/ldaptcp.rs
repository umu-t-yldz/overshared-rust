//! Minimal synchronous LDAP transport over TCP: connect, send a request, read one response
//! LDAPMessage at a time, with an optional GSS security layer (after a GSS-SPNEGO bind) that
//! transparently seals outgoing PDUs and unwraps incoming ones. Pairs with super::ldapwire
//! (encode/decode) and sm_krb::gss (RFC 4121 wrap/unwrap). Sync (std::net) to match the rayon model.

use super::ldapwire::{
    self, parse_message, SearchEntry, OP_SEARCH_RESULT_DONE, OP_SEARCH_RESULT_ENTRY,
};
use anyhow::{bail, Context};
use sm_krb::crypto::Key;
use sm_krb::gss;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// An active GSS security layer (established by a GSS-SPNEGO bind): per-message seal + send
/// sequence, plus a buffer of already-unwrapped bytes (one SASL buffer can hold several PDUs).
struct SecLayer {
    key: Key,
    send_seq: u64,
    seal: bool,
    recv_buf: Vec<u8>,
}

/// A plaintext (or, once bound with GSS, sealed) LDAP connection with a per-request message-id.
pub struct LdapTcp {
    stream: TcpStream,
    next_id: i64,
    sec: Option<SecLayer>,
}

/// Total byte length of the first LDAPMessage at the start of buf: Some(n) if fully present,
/// None if more bytes are needed, Err if the framing is malformed.
fn ldap_message_len(buf: &[u8]) -> anyhow::Result<Option<usize>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != 0x30 {
        bail!("expected LDAPMessage SEQUENCE tag 0x30, got {:#x}", buf[0]);
    }
    let (header_len, content_len) = if buf[1] < 0x80 {
        (2usize, buf[1] as usize)
    } else {
        let n = (buf[1] & 0x7f) as usize;
        if n == 0 || n > 4 {
            bail!("unsupported LDAP length form ({n} length bytes)");
        }
        if buf.len() < 2 + n {
            return Ok(None);
        }
        let mut len = 0usize;
        for &b in &buf[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (2 + n, len)
    };
    let total = header_len + content_len;
    if buf.len() >= total {
        Ok(Some(total))
    } else {
        Ok(None)
    }
}

impl LdapTcp {
    /// Connect to the first resolved address that accepts within timeout.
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
                        sec: None,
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

    /// Wrap op in an LDAPMessage with the next id and send it (sealed if a GSS layer is active).
    fn send(&mut self, op: &[u8]) -> anyhow::Result<i64> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = ldapwire::ldap_message(id, op);
        match &mut self.sec {
            Some(sec) => {
                let wrapped = gss::wrap(&sec.key, sec.send_seq, &msg, sec.seal, false);
                sec.send_seq += 1;
                let mut buf = (wrapped.len() as u32).to_be_bytes().to_vec();
                buf.extend_from_slice(&wrapped);
                self.stream.write_all(&buf)?;
            }
            None => self.stream.write_all(&msg)?,
        }
        self.stream.flush()?;
        Ok(id)
    }

    /// Read exactly one LDAPMessage (sealed path when a GSS layer is active).
    fn read_message(&mut self) -> anyhow::Result<Vec<u8>> {
        if self.sec.is_some() {
            return self.read_message_sealed();
        }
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

    /// Return the next buffered LDAPMessage, unwrapping fresh SASL buffers as needed.
    fn read_message_sealed(&mut self) -> anyhow::Result<Vec<u8>> {
        loop {
            let have = ldap_message_len(&self.sec.as_ref().unwrap().recv_buf)?;
            if let Some(n) = have {
                let sec = self.sec.as_mut().unwrap();
                return Ok(sec.recv_buf.drain(..n).collect());
            }
            let tok = self.recv_sasl_buffer()?;
            let plain = gss::unwrap(&self.sec.as_ref().unwrap().key, &tok)
                .map_err(|e| anyhow::anyhow!("gss unwrap: {e}"))?;
            self.sec
                .as_mut()
                .unwrap()
                .recv_buf
                .extend_from_slice(&plain);
        }
    }

    /// Anonymous simple bind (empty DN + empty password).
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

    /// One SASL bind leg: send bindRequest with the mechanism + optional token, read one
    /// bindResponse. The caller inspects result_code (0 success, 14 saslBindInProgress) + sasl_creds.
    pub fn bind_sasl(
        &mut self,
        mechanism: &str,
        credentials: Option<&[u8]>,
    ) -> anyhow::Result<ldapwire::BindResponse> {
        let id = self.send(&ldapwire::bind_request_sasl(mechanism, credentials))?;
        let raw = self.read_message()?;
        let msg = parse_message(&raw)?;
        if msg.message_id as i64 != id {
            bail!("bind response id mismatch ({} != {id})", msg.message_id);
        }
        ldapwire::parse_bind_response(msg.content)
    }

    /// Bind with SASL GSS-SPNEGO using a prebuilt SPNEGO AP-REQ token, then activate a GSS security
    /// layer for every subsequent message. The per-message key is the GSS context key: for a
    /// one-shot (non-mutual) AP-REQ, as Windows accepts, that is the Kerberos ticket session key.
    /// seal selects confidentiality (true) or integrity-only (false).
    pub fn bind_gss_spnego(&mut self, token: &[u8], key: Key, seal: bool) -> anyhow::Result<()> {
        let br = self.bind_sasl("GSS-SPNEGO", Some(token))?;
        if br.result_code != 0 {
            bail!(
                "GSS-SPNEGO bind failed: result {} ({})",
                br.result_code,
                br.diagnostic
            );
        }
        self.sec = Some(SecLayer {
            key,
            send_seq: 0,
            seal,
            recv_buf: Vec::new(),
        });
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
        }
        Ok(out)
    }

    /// Read a SASL security-layer buffer (4-byte length prefix + payload).
    fn recv_sasl_buffer(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut lenb = [0u8; 4];
        self.stream.read_exact(&mut lenb)?;
        let n = u32::from_be_bytes(lenb) as usize;
        let mut buf = vec![0u8; n];
        self.stream.read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Best-effort unbind (fire-and-forget).
    pub fn unbind(&mut self) {
        let _ = self.send(&ldapwire::unbind_request());
    }

    /// Connect to a DC and bind with Kerberos GSS-SPNEGO sign+seal, returning a connection whose
    /// search() is transparently sealed. Builds a TGT and an ldap/<dc_fqdn> service ticket via
    /// sm_krb; dc_addr is used for both the KDC (88) and the LDAP connection (389).
    pub fn connect_gss(
        dc_addr: &str,
        dc_fqdn: &str,
        realm: &str,
        username: &str,
        password: &str,
        timeout: Duration,
    ) -> anyhow::Result<LdapTcp> {
        let tgt = sm_krb::get_tgt(dc_addr, realm, username, password)?;
        let st = sm_krb::get_service_ticket(dc_addr, &tgt, &["ldap", dc_fqdn])?;
        let token =
            sm_krb::spnego::build_spnego_ap_req(&tgt, &st, sm_krb::spnego::gss_flag::SMB_DEFAULT);
        let mut c = LdapTcp::connect(dc_addr, 389, timeout)?;
        c.bind_gss_spnego(&token, st.session_key, true)?;
        Ok(c)
    }

    /// Read the rootDSE `dnsHostName` over an anonymous plaintext-389 bind — used to resolve the
    /// DC's FQDN for the `ldap/<fqdn>` SPN when `--dc` was given as an IP. `None` if absent.
    pub fn dc_fqdn(dc_addr: &str, timeout: Duration) -> anyhow::Result<Option<String>> {
        let mut c = LdapTcp::connect(dc_addr, 389, timeout)?;
        c.bind_anonymous()?;
        let entries = c.search(
            "",
            0,
            1,
            &ldapwire::filter_present("objectClass"),
            &["dnsHostName"],
        )?;
        c.unbind();
        Ok(entries.first().and_then(|e| e.first("dnsHostName")))
    }
}

#[cfg(test)]
mod tests {
    use super::ldap_message_len;

    #[test]
    fn message_len_short_form() {
        let buf = [0x30, 0x03, 0x02, 0x01, 0x05];
        assert_eq!(ldap_message_len(&buf).unwrap(), Some(5));
    }

    #[test]
    fn message_len_incomplete_returns_none() {
        assert_eq!(ldap_message_len(&[0x30, 0x05, 0x02, 0x01]).unwrap(), None);
        assert_eq!(ldap_message_len(&[0x30]).unwrap(), None);
    }

    #[test]
    fn message_len_long_form() {
        let mut buf = vec![0x30, 0x81, 0x84];
        buf.resize(3 + 0x84, 0u8);
        assert_eq!(ldap_message_len(&buf).unwrap(), Some(3 + 0x84));
        buf.pop();
        assert_eq!(ldap_message_len(&buf).unwrap(), None);
    }

    #[test]
    fn message_len_rejects_bad_tag() {
        assert!(ldap_message_len(&[0x31, 0x02, 0x00, 0x00]).is_err());
    }
}
