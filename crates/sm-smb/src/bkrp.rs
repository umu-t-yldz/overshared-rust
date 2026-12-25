//! MS-BKRP (BackupKey Remote Protocol) over a sealed `\protected_storage` pipe.
//!
//! The domain controller exposes a single method, `BackuprKey` (opnum 0), selected by an action
//! GUID. This module implements `BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID`, which (despite its name)
//! returns the DC's DPAPI domain backup **public key** as a DER X.509 certificate — the public half
//! of the domain recovery key pair, used by the MS-BKRP ClientWrap subprotocol. MS-BKRP requires the
//! RPC connection to use packet privacy, so it rides on [`crate::rpcauth::SealedRpc`] (Kerberos
//! sign+seal). Unlike the LSA private-data path, it is designed for remote callers.

use crate::rpcauth::{RpcAuthError, SealedRpc};
use crate::transport::Connection;
use sm_krb::{ServiceTicket, Tgt};

/// BackupKey interface UUID (3dde7c30-165d-11d1-ab8f-00805f14db40) v1.0, wire-encoded (Data1/2/3
/// little-endian, Data4 as stored).
const BKRP_UUID: [u8; 16] = [
    0x30, 0x7c, 0xde, 0x3d, 0x5d, 0x16, 0xd1, 0x11, 0xab, 0x8f, 0x00, 0x80, 0x5f, 0x14, 0xdb, 0x40,
];
const BKRP_VER: u32 = 1;
const OPNUM_BACKUPR_KEY: u16 = 0;

/// Action GUID `BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID` = {018FF48A-EABA-40C6-8F6D-72370240E967},
/// wire-encoded (Data1/2/3 little-endian). Asks the server for the GUID of the current backup key.
/// (Not to be confused with `BACKUPKEY_BACKUP_GUID` {7F752B10-...}, the server-side *wrap* action,
/// which rejects a NULL input blob with ERROR_INVALID_PARAMETER.)
const RETRIEVE_BACKUP_KEY_GUID: [u8; 16] = [
    0x8a, 0xf4, 0x8f, 0x01, 0xba, 0xea, 0xc6, 0x40, 0x8f, 0x6d, 0x72, 0x37, 0x02, 0x40, 0xe9, 0x67,
];

/// Action GUID `BACKUPKEY_RESTORE_GUID` = {47270C64-2FC7-499B-AC5B-0E37CDCE899A}, wire-encoded
/// (Data1/2/3 little-endian). The ClientWrap server-side unwrap: the client sends a user's
/// domain-key-protected secret (the domain-backup portion of a DPAPI master-key file) as the input
/// blob, and the DC returns the cleartext — the online counterpart to holding the private backup
/// key, for domain-wide DPAPI recovery.
const RESTORE_BACKUP_KEY_GUID: [u8; 16] = [
    0x64, 0x0c, 0x27, 0x47, 0xc7, 0x2f, 0x9b, 0x49, 0xac, 0x5b, 0x0e, 0x37, 0xcd, 0xce, 0x89, 0x9a,
];

#[derive(Debug, thiserror::Error)]
pub enum BkrpError {
    #[error(transparent)]
    Rpc(#[from] RpcAuthError),
    #[error("BackuprKey returned status 0x{0:08x}")]
    Status(u32),
    #[error("malformed {0}")]
    Malformed(&'static str),
}

fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Build the `BackuprKey` IN stub for a RETRIEVE-style action (no input blob). `pGuidActionAgent`
/// is a required `[ref]` GUID pointer — marshalled inline with NO referent id (a referent id shifts
/// every field and faults RPC_X_BAD_STUB_DATA). `pDataIn` is a NULL `[unique]` pointer, and
/// `cbDataIn`/`dwParam` are 0.
fn build_retrieve_stub(action: &[u8; 16]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(action); // pGuidActionAgent [ref]: the 16-byte action GUID inline
    push_u32(&mut s, 0); // pDataIn: [unique] ptr = NULL (structurally valid; non-null faults)
    push_u32(&mut s, 0); // cbDataIn = 0
    push_u32(&mut s, 0); // dwParam = 0
    s
}

/// Build the `BackuprKey` IN stub for a RESTORE-style action carrying an input blob. Per MS-BKRP /
/// impacket the request is a flat NDR struct `{ GUID pguidActionAgent; BYTE_ARRAY pDataIn; DWORD
/// cbDataIn; DWORD dwParam }` — `pDataIn` is an INLINE conformant array (NOT a pointer, so no
/// referent id): at its field position emit the conformance `max_count` then the bytes (4-byte
/// padded), followed by the `cbDataIn`/`dwParam` scalars. (No conformance hoisting — the action
/// GUID sits at offset 0, confirmed by the working RETRIEVE path.)
fn build_restore_stub(action: &[u8; 16], data_in: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(action); // pguidActionAgent: 16-byte action GUID inline
    push_u32(&mut s, data_in.len() as u32); // pDataIn conformant array: max_count
    s.extend_from_slice(data_in); // pDataIn bytes
    while !s.len().is_multiple_of(4) {
        s.push(0);
    }
    push_u32(&mut s, data_in.len() as u32); // cbDataIn
    push_u32(&mut s, 0); // dwParam = 0
    s
}

/// Parse a `BackuprKey` OUT stub that returns a byte blob: `ppDataOut` ([out] unique pointer to a
/// conformant byte array) then the trailing NET_API_STATUS. Returns the blob bytes. `pcbDataOut`
/// and the return status are read defensively (the status is the last 4 bytes).
fn parse_blob_response(stub: &[u8]) -> Result<Vec<u8>, BkrpError> {
    if stub.len() < 4 {
        return Err(BkrpError::Malformed("response short"));
    }
    let status = u32::from_le_bytes([
        stub[stub.len() - 4],
        stub[stub.len() - 3],
        stub[stub.len() - 2],
        stub[stub.len() - 1],
    ]);
    if status != 0 {
        return Err(BkrpError::Status(status));
    }
    let mut p = 0usize;
    let rd = |p: &mut usize| -> Result<u32, BkrpError> {
        let s = stub
            .get(*p..*p + 4)
            .ok_or(BkrpError::Malformed("response oob"))?;
        *p += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let out_ptr = rd(&mut p)?; // ppDataOut: inner [unique] referent
    if out_ptr == 0 {
        return Err(BkrpError::Malformed("null ppDataOut"));
    }
    let count = rd(&mut p)? as usize; // conformant array max_count = *pcbDataOut
    let end = p
        .checked_add(count)
        .ok_or(BkrpError::Malformed("blob len overflow"))?;
    let data = stub
        .get(p..end)
        .ok_or(BkrpError::Malformed("blob bytes oob"))?;
    Ok(data.to_vec())
}

/// Call `BackuprKey(BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID)` over a freshly opened sealed
/// `\protected_storage` pipe and return the DC's domain DPAPI backup **public key** as a DER X.509
/// certificate. Confirms the MS-BKRP interface is reachable remotely over the sealed layer. (The
/// private half — needed for fully offline domain-wide DPAPI decryption — is not exposed by this
/// action; server-side RESTORE or the LSA `G$BCKUPKEY` path would be required for that.)
pub async fn retrieve_backup_pubkey(
    conn: &mut Connection,
    ipc_tree_id: u32,
    tgt: &Tgt,
    service_ticket: &ServiceTicket,
) -> Result<Vec<u8>, BkrpError> {
    let mut rpc = SealedRpc::open(
        conn,
        ipc_tree_id,
        "protected_storage",
        &BKRP_UUID,
        BKRP_VER,
        tgt,
        service_ticket,
    )
    .await?;
    let resp = rpc
        .call(
            conn,
            OPNUM_BACKUPR_KEY,
            &build_retrieve_stub(&RETRIEVE_BACKUP_KEY_GUID),
        )
        .await;
    rpc.close(conn).await;
    let blob = parse_blob_response(&resp?)?;
    // The action returns the backup public key as a DER X.509 certificate (SEQUENCE, 0x30 ...).
    if blob.first() != Some(&0x30) {
        return Err(BkrpError::Malformed("backup pubkey not DER"));
    }
    Ok(blob)
}

/// Call `BackuprKey(BACKUPKEY_RESTORE_GUID, data_in)` over a freshly opened sealed
/// `\protected_storage` pipe: hand the DC a user's domain-key-protected secret (`data_in` — the
/// domain-backup portion of a DPAPI master-key file) and get the cleartext back. This is the
/// server-side ("online") path to domain-wide DPAPI recovery — no private backup key or user
/// password needed, just Domain-Admin-equivalent access to the sealed RPC interface.
///
/// This exposes the RESTORE operation; harvesting a user's master-key file, extracting its
/// domain-key blob, feeding it here, and using the returned master key to decrypt that user's DPAPI
/// blobs is wired by the DPAPI resolver (see `sm-secrets::dpapi`) and is the deferred end-to-end
/// step (needs a harvested master key to live-verify).
pub async fn restore_secret(
    conn: &mut Connection,
    ipc_tree_id: u32,
    tgt: &Tgt,
    service_ticket: &ServiceTicket,
    data_in: &[u8],
) -> Result<Vec<u8>, BkrpError> {
    let mut rpc = SealedRpc::open(
        conn,
        ipc_tree_id,
        "protected_storage",
        &BKRP_UUID,
        BKRP_VER,
        tgt,
        service_ticket,
    )
    .await?;
    let resp = rpc
        .call(
            conn,
            OPNUM_BACKUPR_KEY,
            &build_restore_stub(&RESTORE_BACKUP_KEY_GUID, data_in),
        )
        .await;
    rpc.close(conn).await;
    parse_blob_response(&resp?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retrieve_stub_shape() {
        let s = build_retrieve_stub(&RETRIEVE_BACKUP_KEY_GUID);
        // GUID(16) + pDataIn(4) + cbDataIn(4) + dwParam(4) = 28.
        assert_eq!(s.len(), 28);
        assert_eq!(&s[0..16], &RETRIEVE_BACKUP_KEY_GUID); // action GUID inline ([ref], no referent)
        assert_eq!(&s[16..28], &[0u8; 12]); // pDataIn=NULL, cbDataIn=0, dwParam=0
    }

    #[test]
    fn restore_stub_shape() {
        let blob = [0xABu8; 6]; // not 4-aligned → exercises padding
        let s = build_restore_stub(&RESTORE_BACKUP_KEY_GUID, &blob);
        // GUID(16) | max_count(4) | data(6) | pad(2) | cbDataIn(4) | dwParam(4) = 36. No referent.
        assert_eq!(&s[0..16], &RESTORE_BACKUP_KEY_GUID); // action GUID inline at offset 0
        assert_eq!(u32::from_le_bytes([s[16], s[17], s[18], s[19]]), 6); // pDataIn max_count
        assert_eq!(&s[20..26], &blob); // pDataIn bytes
        assert_eq!(u32::from_le_bytes([s[28], s[29], s[30], s[31]]), 6); // cbDataIn
        assert_eq!(u32::from_le_bytes([s[32], s[33], s[34], s[35]]), 0); // dwParam
        assert_eq!(s.len(), 36);
    }

    #[test]
    fn parse_blob_recovers_guid() {
        let guid: Vec<u8> = (0u8..16).collect();
        let mut p = Vec::new();
        push_u32(&mut p, 0x0002_0004); // ppDataOut referent
        push_u32(&mut p, 16); // max_count = *pcbDataOut
        p.extend_from_slice(&guid);
        push_u32(&mut p, 16); // pcbDataOut value
        push_u32(&mut p, 0); // NET_API_STATUS
        assert_eq!(parse_blob_response(&p).unwrap(), guid);
    }

    #[test]
    fn parse_blob_surfaces_status() {
        let mut p = Vec::new();
        push_u32(&mut p, 0); // ppDataOut NULL
        push_u32(&mut p, 0x0000_0005); // status ACCESS_DENIED
        assert!(matches!(
            parse_blob_response(&p),
            Err(BkrpError::Status(0x5))
        ));
    }
}
