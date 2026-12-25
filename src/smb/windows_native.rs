//! Windows-native SMB enumeration via the Win32 Network Management API.
//!
//! Uses `NetShareEnum` (level 502) to list shares *and* retrieve each share's security
//! descriptor in one call, then parses the DACL into [`ShareAcl`] entries — the Windows
//! equivalent of what the original PowerShell tool collected.
//!
//! Authentication currently uses the caller's security context (run the tool as the
//! target domain user, or via `runas /netonly`). Alternate-credential SMB sessions
//! (`WNetAddConnection2`) are a planned follow-up.

use crate::model::{AccessType, Share, ShareAcl};
use crate::smb::{ShareEnumerator, SmbCredentials};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorDacl, LookupAccountSidW,
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_502};

const NERR_SUCCESS: u32 = 0;
const MAX_PREFERRED_LENGTH: u32 = 0xFFFF_FFFF;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

pub struct WinShareEnumerator {
    _creds: SmbCredentials,
}

impl WinShareEnumerator {
    pub fn new(creds: SmbCredentials) -> Self {
        WinShareEnumerator { _creds: creds }
    }
}

impl ShareEnumerator for WinShareEnumerator {
    fn enumerate(&self, host: &str) -> anyhow::Result<Vec<Share>> {
        let server = to_wide(&format!("\\\\{}", host));
        let mut shares = Vec::new();

        unsafe {
            let mut buf: *mut u8 = null_mut();
            let mut read: u32 = 0;
            let mut total: u32 = 0;
            let mut resume: u32 = 0;

            let status = NetShareEnum(
                server.as_ptr(),
                502,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            );
            if status != NERR_SUCCESS {
                anyhow::bail!("NetShareEnum({host}) failed with status {status}");
            }
            if buf.is_null() {
                return Ok(shares);
            }

            let entries = std::slice::from_raw_parts(buf as *const SHARE_INFO_502, read as usize);
            for info in entries {
                let name = wstr_to_string(info.shi502_netname);
                let remark = opt_string(wstr_to_string(info.shi502_remark));
                let path = opt_string(wstr_to_string(info.shi502_path));
                let acls = parse_dacl(info.shi502_security_descriptor, host, &name, &remark);
                shares.push(Share {
                    computer: host.to_string(),
                    name,
                    path,
                    remark,
                    acls,
                });
            }

            NetApiBufferFree(buf as *mut c_void);
        }

        Ok(shares)
    }

    fn backend_name(&self) -> &'static str {
        "windows-native"
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn opt_string(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

unsafe fn wstr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

/// Parse a security descriptor's DACL into ACL entries.
unsafe fn parse_dacl(
    psd: *mut c_void,
    computer: &str,
    share: &str,
    remark: &Option<String>,
) -> Vec<ShareAcl> {
    let mut acls = Vec::new();
    if psd.is_null() {
        return acls;
    }

    let mut present: i32 = 0;
    let mut pdacl: *mut ACL = null_mut();
    let mut defaulted: i32 = 0;
    if GetSecurityDescriptorDacl(psd, &mut present, &mut pdacl, &mut defaulted) == 0 {
        return acls;
    }

    // A NULL DACL (present but no pointer) grants everyone full access.
    if present != 0 && pdacl.is_null() {
        // NULL DACL == everyone full access; the equivalent share "Full Control" mask.
        const FULL: u32 = 0x001F_01FF;
        acls.push(mk_acl(
            computer,
            share,
            remark,
            "Everyone",
            "Full Control",
            AccessType::Allow,
            FULL,
        ));
        return acls;
    }
    if present == 0 || pdacl.is_null() {
        return acls;
    }

    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if GetAclInformation(
        pdacl,
        &mut info as *mut _ as *mut c_void,
        size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == 0
    {
        return acls;
    }

    for i in 0..info.AceCount {
        let mut pace: *mut c_void = null_mut();
        if GetAce(pdacl, i, &mut pace) == 0 || pace.is_null() {
            continue;
        }
        let header = *(pace as *const ACE_HEADER);
        let (access_type, sid_ptr, mask) = match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => {
                let ace = &*(pace as *const ACCESS_ALLOWED_ACE);
                (
                    AccessType::Allow,
                    &ace.SidStart as *const u32 as *mut c_void,
                    ace.Mask,
                )
            }
            ACCESS_DENIED_ACE_TYPE => {
                let ace = &*(pace as *const ACCESS_DENIED_ACE);
                (
                    AccessType::Deny,
                    &ace.SidStart as *const u32 as *mut c_void,
                    ace.Mask,
                )
            }
            _ => continue,
        };
        let identity = sid_to_name(sid_ptr);
        let permissions = mask_to_perms(mask);
        acls.push(mk_acl(
            computer,
            share,
            remark,
            &identity,
            &permissions,
            access_type,
            mask,
        ));
    }

    acls
}

#[allow(clippy::too_many_arguments)]
fn mk_acl(
    computer: &str,
    share: &str,
    remark: &Option<String>,
    identity: &str,
    permissions: &str,
    access_type: AccessType,
    mask: u32,
) -> ShareAcl {
    ShareAcl {
        computer: computer.to_string(),
        share_name: share.to_string(),
        share_path: None,
        share_remark: remark.clone(),
        identity: identity.to_string(),
        permissions: permissions.to_string(),
        access_type,
        // The Windows-native backend resolves SIDs to display names and does not surface the raw
        // SID here; the BloodHound export falls back to a name-keyed trustee node for these.
        sid: None,
        access_mask: Some(mask),
    }
}

/// Resolve a SID to `DOMAIN\name`, falling back to the string SID.
unsafe fn sid_to_name(sid: *mut c_void) -> String {
    let mut name_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut sid_use: i32 = 0;
    // First call sizes the buffers.
    LookupAccountSidW(
        null(),
        sid,
        null_mut(),
        &mut name_len,
        null_mut(),
        &mut dom_len,
        &mut sid_use,
    );
    if name_len > 0 {
        let mut name = vec![0u16; name_len as usize];
        let mut dom = vec![0u16; dom_len.max(1) as usize];
        let ok = LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        );
        if ok != 0 {
            let n = String::from_utf16_lossy(&name[..name_len as usize]);
            let d = String::from_utf16_lossy(&dom[..dom_len as usize]);
            return if d.is_empty() { n } else { format!("{d}\\{n}") };
        }
    }

    // Fallback: textual SID.
    let mut pstr: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut pstr) != 0 && !pstr.is_null() {
        let s = wstr_to_string(pstr);
        LocalFree(pstr as HLOCAL);
        return s;
    }
    String::from("(unresolved SID)")
}

/// Map a share access mask to a human-readable permission string.
fn mask_to_perms(mask: u32) -> String {
    const FULL: u32 = 0x001F_01FF;
    const CHANGE: u32 = 0x0013_01BF;
    const READ: u32 = 0x0012_00A9;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_APPEND_DATA: u32 = 0x0004;

    if mask & GENERIC_ALL != 0 || mask == FULL {
        return "Full Control".to_string();
    }
    if mask == CHANGE {
        return "Change".to_string();
    }
    if mask == READ {
        return "Read".to_string();
    }

    let mut parts = Vec::new();
    if mask & (FILE_READ_DATA | GENERIC_READ) != 0 {
        parts.push("Read");
    }
    if mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) != 0 {
        parts.push("Write");
    }
    if mask & GENERIC_EXECUTE != 0 {
        parts.push("Execute");
    }
    if parts.is_empty() {
        format!("0x{mask:08X}")
    } else {
        parts.join("/")
    }
}
