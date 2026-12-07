//! libsmbclient-backed SMB enumeration (feature `smb`, Linux).
//!
//! NOTE: this backend links the system `libsmbclient` (Linux: `apt install libsmbclient-dev`)
//! and is only compiled when the `smb` feature is enabled. It targets the `pavao` 0.2 API
//! and should be validated on a Linux host against a live domain — it is not built or tested
//! on Windows. ACL retrieval over libsmbclient (via the `system.nt_sec_desc.*` xattrs) is a
//! follow-up; for now it enumerates share names and records them with empty ACL lists.

use crate::model::Share;
use crate::smb::{ShareEnumerator, SmbCredentials};
use pavao::{SmbClient, SmbCredentials as PavaoCreds, SmbDirentType, SmbOptions};

pub struct LibSmbEnumerator {
    creds: SmbCredentials,
}

impl LibSmbEnumerator {
    pub fn new(creds: SmbCredentials) -> Self {
        LibSmbEnumerator { creds }
    }
}

impl ShareEnumerator for LibSmbEnumerator {
    fn enumerate(&self, host: &str) -> anyhow::Result<Vec<Share>> {
        let server = format!("smb://{}", host);
        let client = SmbClient::new(
            PavaoCreds::default()
                .server(&server)
                .username(self.creds.username.clone().unwrap_or_default())
                .password(self.creds.password.clone().unwrap_or_default())
                .workgroup(self.creds.domain.clone().unwrap_or_default()),
            SmbOptions::default(),
        )
        .map_err(|e| anyhow::anyhow!("smb connect to {host} failed: {e}"))?;

        // Listing the server root yields its shares.
        let entries = client
            .list_dir(&format!("{}/", server))
            .map_err(|e| anyhow::anyhow!("share enumeration on {host} failed: {e}"))?;

        let mut shares = Vec::new();
        for ent in entries {
            if ent.get_type() != SmbDirentType::FileShare {
                continue;
            }
            let name = ent.name().to_string();
            shares.push(Share {
                computer: host.to_string(),
                name,
                path: None,
                remark: Some(ent.comment().to_string()),
                acls: Vec::new(), // TODO: read ACLs via nt_sec_desc xattrs
            });
        }
        Ok(shares)
    }

    fn backend_name(&self) -> &'static str {
        "libsmbclient"
    }
}
