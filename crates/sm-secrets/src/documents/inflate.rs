//! Raw DEFLATE (RFC 1951) decompression — a dependency-free, `forbid(unsafe)` port of Mark Adler's
//! reference `puff.c` inflate. Handles stored, fixed-Huffman, and dynamic-Huffman blocks. Used to
//! read ZIP (OOXML) entries and PDF `FlateDecode` streams without pulling in a compression crate.
//!
//! This is a decompressor only (no compressor), bounded by a caller-supplied output cap to guard
//! against decompression bombs.

const MAXBITS: usize = 15;
const MAXLCODES: usize = 286;
const MAXDCODES: usize = 30;
const FIXLCODES: usize = 288;

/// Length symbol (257..285) base values and extra bits.
const LENS: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEXT: [u16; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// Distance symbol (0..29) base values and extra bits.
const DISTS: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEXT: [u16; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// A canonical Huffman code, as counts-per-length plus symbols sorted by (length, symbol).
struct Huffman {
    counts: [u16; MAXBITS + 1],
    symbols: Vec<i16>,
}

impl Huffman {
    fn empty() -> Huffman {
        Huffman {
            counts: [0; MAXBITS + 1],
            symbols: Vec::new(),
        }
    }
}

/// Build a Huffman table from a list of code lengths. Returns the number of unused codes (`left`):
/// `< 0` = over-subscribed (invalid), `> 0` = incomplete, `0` = complete.
fn construct(h: &mut Huffman, lengths: &[u16]) -> i32 {
    h.counts = [0; MAXBITS + 1];
    for &len in lengths {
        h.counts[len as usize] += 1;
    }
    if h.counts[0] as usize == lengths.len() {
        return 0; // no codes at all — complete (nothing to decode)
    }
    let mut left: i32 = 1;
    for &count in &h.counts[1..=MAXBITS] {
        left <<= 1;
        left -= i32::from(count);
        if left < 0 {
            return left; // over-subscribed
        }
    }
    let mut offs = [0u16; MAXBITS + 2];
    for len in 1..MAXBITS {
        offs[len + 1] = offs[len] + h.counts[len];
    }
    h.symbols = vec![0i16; lengths.len()];
    for (sym, &len) in lengths.iter().enumerate() {
        if len != 0 {
            h.symbols[offs[len as usize] as usize] = sym as i16;
            offs[len as usize] += 1;
        }
    }
    left
}

struct State<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
    out: Vec<u8>,
    max_out: usize,
}

impl State<'_> {
    /// Read `need` bits, least-significant-bit first (DEFLATE bit order).
    fn bits(&mut self, need: u32) -> Result<u32, String> {
        let mut val = self.bitbuf;
        while self.bitcnt < need {
            if self.pos >= self.data.len() {
                return Err("unexpected end of deflate stream".into());
            }
            val |= u32::from(self.data[self.pos]) << self.bitcnt;
            self.pos += 1;
            self.bitcnt += 8;
        }
        self.bitbuf = val >> need;
        self.bitcnt -= need;
        Ok(val & ((1u32 << need) - 1))
    }

    /// Decode one symbol using the given Huffman table.
    fn decode(&mut self, h: &Huffman) -> Result<i32, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAXBITS {
            code |= self.bits(1)? as i32;
            let count = i32::from(h.counts[len]);
            if code - count < first {
                return Ok(i32::from(h.symbols[(index + (code - first)) as usize]));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid huffman code".into())
    }

    fn push(&mut self, b: u8) -> Result<(), String> {
        if self.out.len() >= self.max_out {
            return Err("inflate output exceeds cap".into());
        }
        self.out.push(b);
        Ok(())
    }

    fn stored(&mut self) -> Result<(), String> {
        // Stored blocks are byte-aligned: drop the partial bit buffer.
        self.bitbuf = 0;
        self.bitcnt = 0;
        if self.pos + 4 > self.data.len() {
            return Err("stored block: truncated length header".into());
        }
        let len = self.data[self.pos] as usize | ((self.data[self.pos + 1] as usize) << 8);
        let nlen = self.data[self.pos + 2] as usize | ((self.data[self.pos + 3] as usize) << 8);
        self.pos += 4;
        if len != (!nlen & 0xffff) {
            return Err("stored block: len/nlen mismatch".into());
        }
        if self.pos + len > self.data.len() {
            return Err("stored block: truncated data".into());
        }
        if self.out.len() + len > self.max_out {
            return Err("inflate output exceeds cap".into());
        }
        self.out
            .extend_from_slice(&self.data[self.pos..self.pos + len]);
        self.pos += len;
        Ok(())
    }

    fn codes(&mut self, lencode: &Huffman, distcode: &Huffman) -> Result<(), String> {
        loop {
            let sym = self.decode(lencode)?;
            match sym {
                0..=255 => self.push(sym as u8)?,
                256 => return Ok(()), // end of block
                257..=285 => {
                    let s = (sym - 257) as usize;
                    let len = LENS[s] as usize + self.bits(u32::from(LEXT[s]))? as usize;
                    let dsym = self.decode(distcode)? as usize;
                    if dsym >= MAXDCODES {
                        return Err("invalid distance symbol".into());
                    }
                    let dist = DISTS[dsym] as usize + self.bits(u32::from(DEXT[dsym]))? as usize;
                    if dist > self.out.len() {
                        return Err("distance too far back".into());
                    }
                    if self.out.len() + len > self.max_out {
                        return Err("inflate output exceeds cap".into());
                    }
                    let start = self.out.len() - dist;
                    for k in 0..len {
                        let b = self.out[start + k];
                        self.out.push(b);
                    }
                }
                _ => return Err("invalid length symbol".into()),
            }
        }
    }

    fn fixed(&mut self) -> Result<(), String> {
        let mut lengths = [0u16; FIXLCODES];
        lengths[0..144].fill(8);
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        lengths[280..288].fill(8);
        let mut lencode = Huffman::empty();
        construct(&mut lencode, &lengths);
        let distlens = [5u16; MAXDCODES];
        let mut distcode = Huffman::empty();
        construct(&mut distcode, &distlens);
        self.codes(&lencode, &distcode)
    }

    fn dynamic(&mut self) -> Result<(), String> {
        const ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];
        let hlit = self.bits(5)? as usize + 257;
        let hdist = self.bits(5)? as usize + 1;
        let hclen = self.bits(4)? as usize + 4;
        if hlit > MAXLCODES || hdist > MAXDCODES {
            return Err("dynamic block: bad code counts".into());
        }

        let mut cl = [0u16; 19];
        for &o in ORDER.iter().take(hclen) {
            cl[o] = self.bits(3)? as u16;
        }
        let mut clcode = Huffman::empty();
        if construct(&mut clcode, &cl) != 0 {
            return Err("dynamic block: incomplete code-length code".into());
        }

        let mut lengths = vec![0u16; hlit + hdist];
        let mut index = 0;
        while index < hlit + hdist {
            let sym = self.decode(&clcode)?;
            match sym {
                0..=15 => {
                    lengths[index] = sym as u16;
                    index += 1;
                }
                16 => {
                    if index == 0 {
                        return Err("dynamic block: repeat with no previous length".into());
                    }
                    let prev = lengths[index - 1];
                    let repeat = 3 + self.bits(2)? as usize;
                    if index + repeat > hlit + hdist {
                        return Err("dynamic block: length repeat overflow".into());
                    }
                    for _ in 0..repeat {
                        lengths[index] = prev;
                        index += 1;
                    }
                }
                17 | 18 => {
                    let repeat = if sym == 17 {
                        3 + self.bits(3)? as usize
                    } else {
                        11 + self.bits(7)? as usize
                    };
                    if index + repeat > hlit + hdist {
                        return Err("dynamic block: zero repeat overflow".into());
                    }
                    for _ in 0..repeat {
                        lengths[index] = 0;
                        index += 1;
                    }
                }
                _ => return Err("dynamic block: invalid code-length symbol".into()),
            }
        }

        if lengths[256] == 0 {
            return Err("dynamic block: missing end-of-block code".into());
        }

        let mut lencode = Huffman::empty();
        let mut distcode = Huffman::empty();
        // Over-subscribed (`< 0`) is invalid; incomplete (`> 0`) is tolerated (e.g. a single
        // distance code), matching the reference inflate.
        if construct(&mut lencode, &lengths[..hlit]) < 0 {
            return Err("dynamic block: over-subscribed literal/length code".into());
        }
        if construct(&mut distcode, &lengths[hlit..hlit + hdist]) < 0 {
            return Err("dynamic block: over-subscribed distance code".into());
        }
        self.codes(&lencode, &distcode)
    }
}

/// Inflate a raw DEFLATE stream, producing at most `max_out` bytes.
pub fn inflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut s = State {
        data,
        pos: 0,
        bitbuf: 0,
        bitcnt: 0,
        out: Vec::new(),
        max_out,
    };
    loop {
        let last = s.bits(1)?;
        match s.bits(2)? {
            0 => s.stored()?,
            1 => s.fixed()?,
            2 => s.dynamic()?,
            _ => return Err("invalid deflate block type".into()),
        }
        if last == 1 {
            break;
        }
    }
    Ok(s.out)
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

    // Raw DEFLATE produced by .NET System.IO.Compression.DeflateStream.
    const S1_HEX: &str = "0bc94855282ccd4cce56482aca2fcf5348cbaf50c82acd2d2856c82f4b2d5228014ae72456552aa4e4a7eb0100";
    const S1_TEXT: &str = "The quick brown fox jumps over the lazy dog.";

    #[test]
    fn inflates_fixed_huffman_block() {
        let out = inflate(&unhex(S1_HEX), 1 << 20).expect("inflate");
        assert_eq!(String::from_utf8(out).unwrap(), S1_TEXT);
    }

    #[test]
    fn inflates_fixed_block_with_backreferences() {
        // "PASSWORD=Sup3rSecret! " * 12 + "token=AKIAEXAMPLEKEY1234567890 end." — lots of repeats.
        const S2_HEX: &str = "0b700c0e0ef70f72b10d2e2d302e0a4e4d2e4a2d5154081871a225f9d9a979b68ede9e8eae118ebe013eaedeae918646c626a666e61696060aa979297a00";
        let expected = "PASSWORD=Sup3rSecret! ".repeat(12) + "token=AKIAEXAMPLEKEY1234567890 end.";
        let out = inflate(&unhex(S2_HEX), 1 << 20).expect("inflate");
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    #[test]
    fn inflates_dynamic_huffman_block() {
        // Compact varied text that .NET encodes as a dynamic-Huffman block (BTYPE=2), verified to
        // round-trip; hex short enough to transcribe without truncation.
        const S3_HEX: &str = "3dccc10a82301800e057590fa0d814d26090750a0d2a82c28baced4f45dde6bf99dad3d7a9db77fa8456afa6da925a5bc7e4d3171a8ddf69c13b325a4066df82cbbe51c4706b278d92dd8778f5c94db89b6f8a581008ae6c616169764c374572a1a7e8ba7fac0fc4e91614ab6a53c636934998f7e721988af95f5166763f05283d1ad08828ed80a176dc81378c1c1d60b77c01";
        const S3_TEXT: &str = "config: host=db.corp.local user=svcadmin password=Wq8!zLp3@xTn secret_key=AKIA7Z9Q2M4RBX1C token=ghp_8sKd93LmPq0wZx password2=p@ssw0rd-2024 note=rotate-quarterly";
        let out = inflate(&unhex(S3_HEX), 1 << 20).expect("inflate");
        assert_eq!(String::from_utf8(out).unwrap(), S3_TEXT);
    }

    #[test]
    fn inflates_stored_block() {
        // BFINAL=1, BTYPE=00, then byte-aligned LEN=3/NLEN=~3 and the raw bytes "abc".
        let data = [0x01, 0x03, 0x00, 0xfc, 0xff, b'a', b'b', b'c'];
        let out = inflate(&data, 1 << 20).expect("inflate stored");
        assert_eq!(&out, b"abc");
    }

    #[test]
    fn respects_output_cap() {
        // The fox vector decodes to 44 bytes; a 10-byte cap must error, not allocate unbounded.
        assert!(inflate(&unhex(S1_HEX), 10).is_err());
    }

    #[test]
    fn rejects_truncated_stream() {
        assert!(inflate(&unhex(&S1_HEX[..10]), 1 << 20).is_err());
    }
}
