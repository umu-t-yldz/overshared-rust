//! Online domain DPAPI master-key recovery via MS-BKRP (roadmap M-v2.3).
//!
//! When a crawled master-key file cannot be unsealed by any supplied user credential, its
//! domain-backup secret can be decrypted by the domain controller, which holds the private half of
//! the domain backup key. This drives [`sm_smb::bkrp::restore_secret`] (the `BackuprKey(RESTORE)`
//! method over a Kerberos-sealed `\protected_storage` pipe): hand the DC each master key's
//! domain-key secret and receive the cleartext master key, which then seeds the DPAPI resolver.
//!
//! This is the server-side ("online") path and needs a Kerberos TGT (the sealed RPC transport is
//! Kerberos-only) plus reachability of the DC by its SPN host name. It is gated behind
//! `--dpapi-backupkey` and is for authorized assessment of a domain the operator controls.

use anyhow::{anyhow, Context};
use sm_smb::{bkrp, ops, session, transport::Connection};
use std::time::Duration;

/// Kerberos material + target DC for the online recovery RPC.
pub struct DcAuth {
    /// DC host name reachable by its Kerberos SPN (FQDN, not a bare IP).
    pub dc: String,
    pub realm: String,
    pub username: String,
    pub password: String,
}

/// Ask the DC to decrypt each `(master-key GUID, domain-key secret)` via MS-BKRP RESTORE. Returns
/// `(guid, 64-byte master key)` for each success; failures are logged and skipped (best effort).
pub fn recover(
    auth: &DcAuth,
    items: &[(String, Vec<u8>)],
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building runtime for MS-BKRP recovery")?;
    rt.block_on(recover_async(auth, items))
}

async fn recover_async(
    auth: &DcAuth,
    items: &[(String, Vec<u8>)],
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    let tgt = sm_krb::get_tgt(&auth.dc, &auth.realm, &auth.username, &auth.password)
        .map_err(|e| anyhow!("acquiring TGT from {}: {e}", auth.dc))?;
    let st_smb = sm_krb::get_service_ticket(&auth.dc, &tgt, &["cifs", &auth.dc])
        .map_err(|e| anyhow!("service ticket (SMB): {e}"))?;

    let mut conn = Connection::connect(&auth.dc, Duration::from_secs(5))
        .await
        .with_context(|| format!("connecting to DC {}", auth.dc))?;
    conn.negotiate().await.context("SMB negotiate")?;
    session::kerberos_login(&mut conn, &tgt, &st_smb)
        .await
        .context("Kerberos SMB login")?;
    let unc = format!("\\\\{}\\IPC$", auth.dc);
    let tree = ops::tree_connect(&mut conn, &unc)
        .await
        .context("tree-connect IPC$")?;

    let mut out = Vec::new();
    for (guid, secret) in items {
        // Fresh service ticket per call so the AP-REQ authenticator does not replay-collide.
        let st = match sm_krb::get_service_ticket(&auth.dc, &tgt, &["cifs", &auth.dc]) {
            Ok(st) => st,
            Err(e) => {
                log::warn!("DPAPI/BKRP {guid}: service ticket: {e}");
                continue;
            }
        };
        match bkrp::restore_secret(&mut conn, tree.tree_id, &tgt, &st, secret).await {
            Ok(plain) => match masterkey_from_restore(&plain) {
                Some(mk) => out.push((guid.clone(), mk)),
                None => log::warn!(
                    "DPAPI/BKRP {guid}: unexpected {}-byte RESTORE response",
                    plain.len()
                ),
            },
            Err(e) => log::warn!("DPAPI/BKRP {guid}: RESTORE: {e}"),
        }
    }
    let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
    Ok(out)
}

/// The ClientWrap RESTORE response for a DPAPI domain key is the 64-byte cleartext master key.
/// Only an exact 64-byte response is accepted; any other length is rejected (and logged by the
/// caller with the raw length) rather than guessing which 64 bytes are the key — a wrong slice
/// would seed a bad key that silently fails to decrypt.
fn masterkey_from_restore(plain: &[u8]) -> Option<Vec<u8>> {
    (plain.len() == 64).then(|| plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masterkey_from_restore_accepts_only_64_bytes() {
        assert!(masterkey_from_restore(&[0u8; 32]).is_none());
        assert_eq!(masterkey_from_restore(&[7u8; 64]).unwrap().len(), 64);
        // A longer response is rejected (not blindly sliced) — the caller logs the raw length.
        assert!(masterkey_from_restore(&[9u8; 80]).is_none());
        assert!(masterkey_from_restore(&[]).is_none());
    }
}
