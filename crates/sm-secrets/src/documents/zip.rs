//! Minimal, dependency-free ZIP reader — enough to list entries and extract STORED (0) or
//! DEFLATE (8) members, built on [`super::inflate`]. Used to read OOXML parts (docx/xlsx/pptx) and
//! plain `.zip` archives found on shares. ZIP64 and encrypted entries are not supported (best
//! effort — those entries are skipped/erroring, never panicking).

use super::inflate::inflate;

const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const CDH_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const LFH_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A central-directory entry.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    method: u16,
    comp_size: u32,
    pub uncomp_size: u32,
    local_offset: u32,
}

/// Locate the End-Of-Central-Directory record by scanning the trailing bytes (its variable-length
/// comment means it is not at a fixed offset).
fn find_eocd(b: &[u8]) -> Option<usize> {
    if b.len() < 22 {
        return None;
    }
    let scan_start = b.len().saturating_sub(22 + 0xFFFF);
    (scan_start..=b.len() - 22)
        .rev()
        .find(|&i| b[i..i + 4] == EOCD_SIG)
}

/// List the archive's entries from its central directory.
pub fn entries(b: &[u8]) -> Result<Vec<Entry>, String> {
    let eocd = find_eocd(b).ok_or("not a zip archive (no end-of-central-directory record)")?;
    let total = u16le(b, eocd + 10).ok_or("truncated EOCD")? as usize;
    let cd_off = u32le(b, eocd + 16).ok_or("truncated EOCD")? as usize;

    let mut out = Vec::new();
    let mut pos = cd_off;
    for _ in 0..total {
        if b.get(pos..pos + 4) != Some(&CDH_SIG[..]) {
            break; // ZIP64 or malformed central directory — stop at what we could read.
        }
        let method = u16le(b, pos + 10).ok_or("truncated central directory header")?;
        let comp_size = u32le(b, pos + 20).ok_or("truncated central directory header")?;
        let uncomp_size = u32le(b, pos + 24).ok_or("truncated central directory header")?;
        let nlen = u16le(b, pos + 28).ok_or("truncated central directory header")? as usize;
        let elen = u16le(b, pos + 30).ok_or("truncated central directory header")? as usize;
        let clen = u16le(b, pos + 32).ok_or("truncated central directory header")? as usize;
        let local_offset = u32le(b, pos + 42).ok_or("truncated central directory header")?;
        let name_bytes = b
            .get(pos + 46..pos + 46 + nlen)
            .ok_or("truncated entry name")?;
        out.push(Entry {
            name: String::from_utf8_lossy(name_bytes).into_owned(),
            method,
            comp_size,
            uncomp_size,
            local_offset,
        });
        pos += 46 + nlen + elen + clen;
    }
    Ok(out)
}

/// Extract one entry's uncompressed bytes (capped at `max_out`).
pub fn read_entry(b: &[u8], e: &Entry, max_out: usize) -> Result<Vec<u8>, String> {
    let lo = e.local_offset as usize;
    if b.get(lo..lo + 4) != Some(&LFH_SIG[..]) {
        return Err("bad local file header".into());
    }
    let nlen = u16le(b, lo + 26).ok_or("truncated local header")? as usize;
    let elen = u16le(b, lo + 28).ok_or("truncated local header")? as usize;
    let data_off = lo + 30 + nlen + elen;
    let comp = e.comp_size as usize;
    let data = b
        .get(data_off..data_off + comp)
        .ok_or("truncated entry data")?;
    match e.method {
        0 => {
            if data.len() > max_out {
                return Err("stored entry exceeds output cap".into());
            }
            Ok(data.to_vec())
        }
        8 => inflate(data, max_out),
        m => Err(format!("unsupported zip compression method {m}")),
    }
}

/// Find an entry by exact path and extract it.
pub fn read_named(b: &[u8], name: &str, max_out: usize) -> Option<Vec<u8>> {
    let entries = entries(b).ok()?;
    let e = entries.iter().find(|e| e.name == name)?;
    read_entry(b, e, max_out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // A real .zip (System.IO.Compression.ZipFile) containing hello.txt = "hello from a zip entry\n"
    // and data/secret.txt = "password=Zip$ecret42\n". DEFLATE-compressed.
    const ZIP_HEX: &str = include_str!("testdata/sample_zip.hex");

    #[test]
    fn lists_and_extracts_entries() {
        let z = unhex(ZIP_HEX.trim());
        let es = entries(&z).expect("entries");
        assert!(es.iter().any(|e| e.name == "hello.txt"));
        assert!(es.iter().any(|e| e.name == "data/secret.txt"));

        let hello = read_named(&z, "hello.txt", 1 << 20).expect("hello");
        assert_eq!(String::from_utf8_lossy(&hello), "hello from a zip entry\n");

        let secret = read_named(&z, "data/secret.txt", 1 << 20).expect("secret");
        assert!(String::from_utf8_lossy(&secret).contains("password=Zip$ecret42"));
    }

    #[test]
    fn non_zip_is_rejected() {
        assert!(entries(b"not a zip file at all, just text").is_err());
    }

    #[test]
    fn missing_entry_returns_none() {
        let z = unhex(ZIP_HEX.trim());
        assert!(read_named(&z, "nope.txt", 1 << 20).is_none());
    }
}
