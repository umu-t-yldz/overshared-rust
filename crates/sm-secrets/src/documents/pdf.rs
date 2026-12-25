//! Best-effort PDF text extraction (roadmap M-v2.2 A2), dependency-free.
//!
//! Walks the file's `stream … endstream` regions, inflates those marked `/FlateDecode` (via
//! [`super::inflate`]), and pulls literal `(…)` strings out of the content streams — the operands
//! of the text-showing operators (`Tj`, `TJ`, `'`, `"`). This recovers selectable text from
//! normally-produced PDFs; it does not implement CID-font/ToUnicode CMaps, object/xref streams, or
//! hex strings, so some PDFs yield little or nothing. That is acceptable: the goal is to feed the
//! content-rule engine whatever text it can, never to render the document.

use super::inflate::inflate;

const MAX_STREAM: usize = 16 * 1024 * 1024;
const MAX_TEXT: usize = 16 * 1024 * 1024;

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Extract text from a PDF. `None` if nothing readable was found.
pub fn extract(data: &[u8]) -> Option<String> {
    if !data.starts_with(b"%PDF") {
        return None;
    }
    let mut out = String::new();
    let mut i = 0;
    while let Some(s) = find(data, b"stream", i) {
        // The object's dictionary is between its `obj` header and `stream`. Anchor the FlateDecode
        // search to that dictionary (back to the nearest preceding `obj`, bounded) rather than a
        // fixed window, so a long dictionary is not misread as uncompressed.
        let window = s.saturating_sub(64 * 1024);
        let dict_start = data[window..s]
            .windows(3)
            .rposition(|w| w == b"obj")
            .map(|p| window + p)
            .unwrap_or(window);
        let flate = find(&data[dict_start..s], b"/FlateDecode", 0).is_some();

        // Stream data begins after `stream` and its EOL (CR?LF).
        let mut ds = s + "stream".len();
        if data.get(ds) == Some(&b'\r') {
            ds += 1;
        }
        if data.get(ds) == Some(&b'\n') {
            ds += 1;
        }
        let end = match find(data, b"endstream", ds) {
            Some(e) => e,
            None => break,
        };
        let raw = &data[ds..end];
        let decoded = if flate {
            inflate(raw, MAX_STREAM).unwrap_or_default()
        } else {
            raw.to_vec()
        };
        extract_literals(&decoded, &mut out);
        if out.len() >= MAX_TEXT {
            super::truncate_on_boundary(&mut out, MAX_TEXT);
            break;
        }
        i = end + "endstream".len();
    }
    if out.trim().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Pull literal `(…)` PDF strings out of a (decoded) content stream, decoding backslash escapes,
/// and append them to `out` separated by spaces.
fn extract_literals(data: &[u8], out: &mut String) {
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'(' {
            i += 1;
            continue;
        }
        i += 1;
        let mut depth = 1u32;
        let mut s: Vec<u8> = Vec::new();
        while i < data.len() && depth > 0 {
            match data[i] {
                b'\\' => {
                    i += 1;
                    if i >= data.len() {
                        break;
                    }
                    match data[i] {
                        b'n' => s.push(b'\n'),
                        b'r' => s.push(b'\r'),
                        b't' => s.push(b'\t'),
                        b'b' => s.push(8),
                        b'f' => s.push(12),
                        b'(' => s.push(b'('),
                        b')' => s.push(b')'),
                        b'\\' => s.push(b'\\'),
                        d @ b'0'..=b'7' => {
                            // Up to three octal digits.
                            let mut val = u32::from(d - b'0');
                            let mut k = 0;
                            while k < 2 && matches!(data.get(i + 1), Some(b'0'..=b'7')) {
                                i += 1;
                                val = val * 8 + u32::from(data[i] - b'0');
                                k += 1;
                            }
                            s.push(val as u8);
                        }
                        b'\n' => {}
                        b'\r' => {
                            if data.get(i + 1) == Some(&b'\n') {
                                i += 1;
                            }
                        }
                        other => s.push(other),
                    }
                    i += 1;
                }
                b'(' => {
                    depth += 1;
                    s.push(b'(');
                    i += 1;
                }
                b')' => {
                    depth -= 1;
                    if depth > 0 {
                        s.push(b')');
                    }
                    i += 1;
                }
                c => {
                    s.push(c);
                    i += 1;
                }
            }
        }
        out.push_str(&String::from_utf8_lossy(&s));
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_literals_with_escapes() {
        let mut out = String::new();
        extract_literals(
            b"BT (Hello) Tj (user\\(1\\): p@ss) Tj (octal\\101) Tj ET",
            &mut out,
        );
        assert!(out.contains("Hello"));
        assert!(out.contains("user(1): p@ss"));
        assert!(out.contains("octalA")); // \101 == 'A'
    }

    #[test]
    fn non_pdf_returns_none() {
        assert!(extract(b"just some bytes, not a pdf").is_none());
    }

    #[test]
    fn extracts_text_from_uncompressed_pdf() {
        // A tiny hand-built PDF with one uncompressed content stream showing text.
        let body = b"BT /F1 12 Tf (password=PdfSecret1) Tj ET";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n4 0 obj\n<< /Length 40 >>\nstream\n");
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        let text = extract(&pdf).expect("some text");
        assert!(text.contains("password=PdfSecret1"), "got: {text}");
    }
}
