//! Parsing of Windows self-relative SECURITY_DESCRIPTORs (MS-DTYP) into DACL ACEs.
//!
//! Used to turn the raw security descriptor returned by `NetrShareGetInfo` level 502 (and later
//! file-level QUERY_INFO) into `(SID, access-mask, allow/deny)` entries for risk analysis.
//! SIDs are kept as strings (`S-1-5-...`); well-known SIDs get a friendly name.

#[derive(Debug, thiserror::Error)]
pub enum SdError {
    #[error("security descriptor too short")]
    Short,
    #[error("field out of bounds")]
    Oob,
}

/// One access-control entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub sid: String,
    pub mask: u32,
    pub allow: bool,
    /// Resolved principal name (`DOMAIN\name`), filled in later by an LSAT lookup for domain SIDs
    /// the static well-known table can't name. `None` until resolved (or if resolution failed).
    pub name: Option<String>,
}

const SE_DACL_PRESENT: u16 = 0x0004;
const ACE_ALLOWED: u8 = 0x00;
const ACE_DENIED: u8 = 0x01;

fn u16le(b: &[u8], o: usize) -> Result<u16, SdError> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(SdError::Oob)
}
fn u32le(b: &[u8], o: usize) -> Result<u32, SdError> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(SdError::Oob)
}

/// Parse a SID starting at `o`; returns `(string, byte_length)`.
pub fn parse_sid(b: &[u8], o: usize) -> Result<(String, usize), SdError> {
    let rev = *b.get(o).ok_or(SdError::Oob)?;
    let sub_count = *b.get(o + 1).ok_or(SdError::Oob)? as usize;
    let ia = b.get(o + 2..o + 8).ok_or(SdError::Oob)?;
    // 48-bit big-endian identifier authority.
    let authority = ia.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    let mut s = format!("S-{rev}-{authority}");
    let mut p = o + 8;
    for _ in 0..sub_count {
        let sa = u32le(b, p)?;
        s.push_str(&format!("-{sa}"));
        p += 4;
    }
    Ok((s, p - o))
}

/// A parsed self-relative SECURITY_DESCRIPTOR: owner/group SIDs (as strings, when present) plus the
/// DACL. Owner/group are `None` when the descriptor's OffsetOwner/OffsetGroup are zero.
#[derive(Debug, Clone, Default)]
pub struct SecurityDescriptor {
    pub owner: Option<String>,
    pub group: Option<String>,
    pub dacl: Vec<Ace>,
}

/// Parse a full self-relative security descriptor (owner + group + DACL). Additive sibling of
/// [`parse_dacl`]: both decode the DACL through the same shared path, so an identical input yields
/// an identical `Vec<Ace>`.
pub fn parse_security_descriptor(sd: &[u8]) -> Result<SecurityDescriptor, SdError> {
    if sd.len() < 20 {
        return Err(SdError::Short);
    }
    let control = u16le(sd, 2)?;
    let off_owner = u32le(sd, 4)? as usize;
    let off_group = u32le(sd, 8)? as usize;
    let off_dacl = u32le(sd, 16)? as usize;
    let owner = if off_owner != 0 {
        Some(parse_sid(sd, off_owner)?.0)
    } else {
        None
    };
    let group = if off_group != 0 {
        Some(parse_sid(sd, off_group)?.0)
    } else {
        None
    };
    let dacl = parse_dacl_at(sd, control, off_dacl)?;
    Ok(SecurityDescriptor { owner, group, dacl })
}

/// Parse the DACL out of a self-relative security descriptor.
pub fn parse_dacl(sd: &[u8]) -> Result<Vec<Ace>, SdError> {
    if sd.len() < 20 {
        return Err(SdError::Short);
    }
    let control = u16le(sd, 2)?;
    let dacl_off = u32le(sd, 16)? as usize;
    parse_dacl_at(sd, control, dacl_off)
}

/// Shared DACL walk: given the descriptor control word and the DACL offset, decode the allow/deny
/// ACEs. Used by both [`parse_dacl`] and [`parse_security_descriptor`].
fn parse_dacl_at(sd: &[u8], control: u16, dacl_off: usize) -> Result<Vec<Ace>, SdError> {
    if control & SE_DACL_PRESENT == 0 || dacl_off == 0 {
        return Ok(Vec::new()); // no DACL present => (NULL DACL) no explicit entries
    }
    // ACL header.
    let ace_count = u16le(sd, dacl_off + 4)? as usize;
    let mut p = dacl_off + 8;
    let mut out = Vec::with_capacity(ace_count);
    for _ in 0..ace_count {
        let ace_type = *sd.get(p).ok_or(SdError::Oob)?;
        let ace_size = u16le(sd, p + 2)? as usize;
        if ace_type == ACE_ALLOWED || ace_type == ACE_DENIED {
            let mask = u32le(sd, p + 4)?;
            let (sid, _) = parse_sid(sd, p + 8)?;
            out.push(Ace {
                sid,
                mask,
                allow: ace_type == ACE_ALLOWED,
                name: None,
            });
        }
        if ace_size == 0 {
            break; // malformed; avoid infinite loop
        }
        p += ace_size;
    }
    Ok(out)
}

/// Friendly name for a well-known SID, if recognised. Covers the universal fixed SIDs and the
/// domain-relative well-known RIDs (`S-1-5-21-<domain>-<RID>` for RID 500–527), so a DC's share
/// ACLs show e.g. `Domain Users` / `Domain Admins` instead of a raw SID. Custom principals (RID
/// >= 1000) are not well-known and return `None` (they need an LSA/LDAP lookup to resolve).
pub fn well_known_name(sid: &str) -> Option<&'static str> {
    exact_well_known(sid).or_else(|| domain_rid_name(sid))
}

fn exact_well_known(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-0-0" => "Null",
        "S-1-1-0" => "Everyone",
        "S-1-3-0" => "Creator Owner",
        "S-1-5-7" => "Anonymous",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-32-547" => "Power Users",
        _ => return None,
    })
}

/// Resolve a domain-relative SID `S-1-5-21-a-b-c-RID` to the universal name for its well-known RID.
/// The domain identifier (a-b-c) varies per domain but the RID→name mapping is fixed. Returns
/// `None` for anything that is not exactly `S-1-5-21-<3 numeric subauths>-<well-known RID>`.
fn domain_rid_name(sid: &str) -> Option<&'static str> {
    let rest = sid.strip_prefix("S-1-5-21-")?;
    let mut parts = rest.split('-');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    let rid = parts.next()?;
    if parts.next().is_some() {
        return None; // more than a-b-c-RID -> not a plain domain principal SID
    }
    // All four components must be numeric (u32 subauthorities).
    if [a, b, c, rid].iter().any(|p| p.parse::<u32>().is_err()) {
        return None;
    }
    Some(match rid.parse::<u32>().ok()? {
        500 => "Administrator",
        501 => "Guest",
        502 => "krbtgt",
        512 => "Domain Admins",
        513 => "Domain Users",
        514 => "Domain Guests",
        515 => "Domain Computers",
        516 => "Domain Controllers",
        517 => "Cert Publishers",
        518 => "Schema Admins",
        519 => "Enterprise Admins",
        520 => "Group Policy Creator Owners",
        521 => "Read-only Domain Controllers",
        522 => "Cloneable Domain Controllers",
        525 => "Protected Users",
        526 => "Key Admins",
        527 => "Enterprise Key Admins",
        _ => return None,
    })
}

/// Map a share-permission access mask to a coarse right (full/change/read), matching the
/// original tool's buckets.
pub fn mask_to_right(mask: u32) -> &'static str {
    const FULL: u32 = 0x001F_01FF;
    const CHANGE: u32 = 0x0013_01BF;
    const READ: u32 = 0x0012_00A9;
    if mask & FULL == FULL {
        "Full Control"
    } else if mask & CHANGE == CHANGE {
        "Change"
    } else if mask & READ == READ {
        "Read"
    } else {
        "Custom"
    }
}

/// Map an NTFS (per-object / file-system) access mask to a Windows-Explorer-style right. Richer
/// than [`mask_to_right`] (the share-level bucket), and kept separate so the share path and its
/// KATs are untouched. Generic rights (`GENERIC_READ`/`WRITE`/`EXECUTE`/`ALL`) are first expanded
/// into their file-specific equivalents, then the four generic bits are cleared, then the mask is
/// classified most-privileged-first with a `(mask & TIER) == TIER` containment test. `is_dir`
/// relabels the Read+Execute tier as `List` for a directory.
pub fn mask_to_right_ntfs(mask: u32, is_dir: bool) -> &'static str {
    // Generic-access bits (MS-DTYP ACCESS_MASK) and their file-object mappings.
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

    let mut m = mask;
    if m & GENERIC_READ != 0 {
        m |= FILE_GENERIC_READ;
    }
    if m & GENERIC_WRITE != 0 {
        m |= FILE_GENERIC_WRITE;
    }
    if m & GENERIC_EXECUTE != 0 {
        m |= FILE_GENERIC_EXECUTE;
    }
    if m & GENERIC_ALL != 0 {
        m |= FILE_ALL_ACCESS;
    }
    m &= !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);

    // Right tiers, most-privileged first (matches Windows' "effective permissions" buckets).
    const FULL_CONTROL: u32 = 0x001F_01FF;
    const MODIFY: u32 = 0x0003_01BF;
    const READ_AND_EXECUTE: u32 = 0x0012_00A9;
    const READ: u32 = 0x0012_0089;
    const WRITE: u32 = 0x0012_0116;
    if m & FULL_CONTROL == FULL_CONTROL {
        "FullControl"
    } else if m & MODIFY == MODIFY {
        "Modify"
    } else if m & READ_AND_EXECUTE == READ_AND_EXECUTE {
        if is_dir {
            "List"
        } else {
            "ReadAndExecute"
        }
    } else if m & READ == READ {
        "Read"
    } else if m & WRITE == WRITE {
        "Write"
    } else {
        "Special"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_everyone_full_sd() {
        // Build a self-relative SD with a DACL containing one allow ACE: Everyone (S-1-1-0) full.
        let mut sd = Vec::new();
        sd.push(1); // Revision
        sd.push(0); // Sbz1
        sd.extend_from_slice(&SE_DACL_PRESENT.to_le_bytes()); // Control
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetOwner
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetGroup
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetSacl
        sd.extend_from_slice(&20u32.to_le_bytes()); // OffsetDacl = 20
                                                    // DACL at offset 20.
                                                    // ACE: Everyone SID = S-1-1-0 -> rev1, subcount1, auth=1, sub=0  => 8 + 4 = 12 bytes.
                                                    // ACE size = 8 (hdr+mask) + 12 (sid) = 20.
        let dacl_size = 8 + 20u16;
        sd.push(2); // AclRevision
        sd.push(0); // Sbz1
        sd.extend_from_slice(&dacl_size.to_le_bytes()); // AclSize
        sd.extend_from_slice(&1u16.to_le_bytes()); // AceCount
        sd.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
                                                   // ACE
        sd.push(ACE_ALLOWED);
        sd.push(0); // flags
        sd.extend_from_slice(&20u16.to_le_bytes()); // AceSize
        sd.extend_from_slice(&0x001F_01FFu32.to_le_bytes()); // mask = full
                                                             // SID S-1-1-0
        sd.push(1); // rev
        sd.push(1); // sub count
        sd.extend_from_slice(&[0, 0, 0, 0, 0, 1]); // authority = 1
        sd.extend_from_slice(&0u32.to_le_bytes()); // sub authority 0

        let aces = parse_dacl(&sd).unwrap();
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].sid, "S-1-1-0");
        assert!(aces[0].allow);
        assert_eq!(mask_to_right(aces[0].mask), "Full Control");
        assert_eq!(well_known_name(&aces[0].sid), Some("Everyone"));

        // The full-descriptor parse of the same bytes yields owner/group None (OffsetOwner/Group = 0)
        // and the identical DACL the thin `parse_dacl` wrapper produces.
        let sdx = parse_security_descriptor(&sd).unwrap();
        assert_eq!(sdx.owner, None);
        assert_eq!(sdx.group, None);
        assert_eq!(sdx.dacl, aces);
    }

    #[test]
    fn parse_security_descriptor_reads_owner_group_and_dacl() {
        // Self-relative SD with non-zero OffsetOwner/OffsetGroup, a zero SACL, and a one-ACE DACL.
        // Layout: 20-byte header, owner SID @20, group SID @32, DACL @60.
        let mut sd = vec![1u8, 0]; // Revision, Sbz1
        sd.extend_from_slice(&SE_DACL_PRESENT.to_le_bytes()); // Control
        sd.extend_from_slice(&20u32.to_le_bytes()); // OffsetOwner
        sd.extend_from_slice(&32u32.to_le_bytes()); // OffsetGroup
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetSacl (none)
        sd.extend_from_slice(&60u32.to_le_bytes()); // OffsetDacl
        assert_eq!(sd.len(), 20);
        // Owner SID S-1-5-18 (SYSTEM): rev1, subcount1, auth=5, sub=18 → 12 bytes.
        sd.push(1);
        sd.push(1);
        sd.extend_from_slice(&[0, 0, 0, 0, 0, 5]);
        sd.extend_from_slice(&18u32.to_le_bytes());
        assert_eq!(sd.len(), 32);
        // Group SID S-1-5-21-1-2-3-513: rev1, subcount5, auth=5 → 8 + 5*4 = 28 bytes.
        sd.push(1);
        sd.push(5);
        sd.extend_from_slice(&[0, 0, 0, 0, 0, 5]);
        for s in [21u32, 1, 2, 3, 513] {
            sd.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(sd.len(), 60);
        // DACL @60: one allow ACE for Everyone (S-1-1-0), full access.
        let dacl_size = 8 + 20u16;
        sd.push(2); // AclRevision
        sd.push(0);
        sd.extend_from_slice(&dacl_size.to_le_bytes());
        sd.extend_from_slice(&1u16.to_le_bytes()); // AceCount
        sd.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        sd.push(ACE_ALLOWED);
        sd.push(0);
        sd.extend_from_slice(&20u16.to_le_bytes());
        sd.extend_from_slice(&0x001F_01FFu32.to_le_bytes());
        sd.push(1);
        sd.push(1);
        sd.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
        sd.extend_from_slice(&0u32.to_le_bytes());

        let parsed = parse_security_descriptor(&sd).unwrap();
        assert_eq!(parsed.owner.as_deref(), Some("S-1-5-18"));
        assert_eq!(parsed.group.as_deref(), Some("S-1-5-21-1-2-3-513"));
        assert_eq!(parsed.dacl.len(), 1);
        assert_eq!(parsed.dacl[0].sid, "S-1-1-0");
        assert!(parsed.dacl[0].allow);
        // The thin `parse_dacl` wrapper over the same bytes returns the identical Vec<Ace>.
        assert_eq!(parse_dacl(&sd).unwrap(), parsed.dacl);
    }

    #[test]
    fn mask_to_right_ntfs_buckets() {
        assert_eq!(mask_to_right_ntfs(0x001F_01FF, false), "FullControl");
        assert_eq!(mask_to_right_ntfs(0x0003_01BF, false), "Modify");
        assert_eq!(mask_to_right_ntfs(0x0012_00A9, false), "ReadAndExecute");
        assert_eq!(mask_to_right_ntfs(0x0012_00A9, true), "List"); // dir relabel
        assert_eq!(mask_to_right_ntfs(0x0012_0089, false), "Read");
        assert_eq!(mask_to_right_ntfs(0x0012_0116, false), "Write"); // FILE_GENERIC_WRITE
                                                                     // Generic rights expand before classification.
        assert_eq!(mask_to_right_ntfs(0x8000_0000, false), "Read"); // GENERIC_READ
        assert_eq!(mask_to_right_ntfs(0x4000_0000, false), "Write"); // GENERIC_WRITE -> FILE_GENERIC_WRITE
        assert_eq!(mask_to_right_ntfs(0x1000_0000, false), "FullControl"); // GENERIC_ALL
        assert_eq!(mask_to_right_ntfs(0x0000_0001, false), "Special"); // junk / unclassifiable
    }

    #[test]
    fn resolves_well_known_domain_rids() {
        // Domain-relative RIDs resolve regardless of the domain identifier.
        assert_eq!(
            well_known_name("S-1-5-21-702416465-2486622974-2972522756-513"),
            Some("Domain Users")
        );
        assert_eq!(well_known_name("S-1-5-21-1-2-3-512"), Some("Domain Admins"));
        assert_eq!(well_known_name("S-1-5-21-1-2-3-514"), Some("Domain Guests"));
        assert_eq!(
            well_known_name("S-1-5-21-1-2-3-515"),
            Some("Domain Computers")
        );
        assert_eq!(
            well_known_name("S-1-5-21-1-2-3-519"),
            Some("Enterprise Admins")
        );
        assert_eq!(well_known_name("S-1-5-21-1-2-3-500"), Some("Administrator"));
    }

    #[test]
    fn custom_domain_principals_are_not_well_known() {
        // RID >= 1000 is a tenant-specific user/group; needs an LSA/LDAP lookup, not a static map.
        assert_eq!(well_known_name("S-1-5-21-1-2-3-1126"), None);
        assert_eq!(well_known_name("S-1-5-21-1-2-3-1000"), None);
    }

    #[test]
    fn non_domain_or_malformed_sids_fall_through() {
        // Fixed well-known still works, and non-matching shapes return None (raw SID is shown).
        assert_eq!(well_known_name("S-1-5-18"), Some("SYSTEM"));
        assert_eq!(well_known_name("S-1-5-21-1-2-3"), None); // no RID component
        assert_eq!(well_known_name("S-1-5-21-1-2-3-4-513"), None); // too many components
        assert_eq!(well_known_name("S-1-5-21-a-b-c-513"), None); // non-numeric domain id
        assert_eq!(well_known_name("not-a-sid"), None);
    }
}
