//! Text extraction from OOXML (docx/xlsx/pptx) and plain ZIP archives, built on [`super::zip`].
//!
//! OOXML files are ZIP containers of XML parts; this reads the parts that carry user text and
//! strips the XML markup. It is deliberately simple (tag-strip + entity-decode, not a full
//! WordprocessingML/SpreadsheetML model) — enough for the content-rule engine to hunt keywords and
//! high-entropy tokens inside documents.

use super::zip;

/// Per-entry inflate cap (16 MiB) — bounds a decompression bomb inside a document.
const MAX_ENTRY: usize = 16 * 1024 * 1024;
/// Overall extracted-text cap, so a huge document cannot blow up memory.
const MAX_TEXT: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum Kind {
    Docx,
    Xlsx,
    Pptx,
}

fn wants(kind: Kind, name: &str) -> bool {
    match kind {
        Kind::Docx => {
            name == "word/document.xml"
                || name == "word/footnotes.xml"
                || name == "word/endnotes.xml"
                || name == "word/comments.xml"
                || (name.starts_with("word/header") && name.ends_with(".xml"))
                || (name.starts_with("word/footer") && name.ends_with(".xml"))
        }
        Kind::Xlsx => {
            name == "xl/sharedStrings.xml"
                || (name.starts_with("xl/worksheets/") && name.ends_with(".xml"))
                || name.starts_with("xl/comments")
        }
        Kind::Pptx => {
            (name.starts_with("ppt/slides/slide") && name.ends_with(".xml"))
                || (name.starts_with("ppt/notesSlides/") && name.ends_with(".xml"))
        }
    }
}

/// Extract text from an OOXML document of the given kind. `None` if it is not a readable ZIP or has
/// no text parts.
pub fn extract(bytes: &[u8], kind: Kind) -> Option<String> {
    let entries = zip::entries(bytes).ok()?;
    let mut text = String::new();
    for e in &entries {
        if wants(kind, &e.name) {
            if let Ok(raw) = zip::read_entry(bytes, e, MAX_ENTRY) {
                strip_xml_into(&String::from_utf8_lossy(&raw), &mut text);
                text.push('\n');
            }
        }
        if text.len() >= MAX_TEXT {
            super::truncate_on_boundary(&mut text, MAX_TEXT);
            break;
        }
    }
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Extract text from a plain ZIP archive by concatenating its text-like entries.
pub fn extract_zip(bytes: &[u8]) -> Option<String> {
    let entries = zip::entries(bytes).ok()?;
    let mut text = String::new();
    for e in &entries {
        if is_textlike(&e.name) {
            if let Ok(raw) = zip::read_entry(bytes, e, MAX_ENTRY) {
                text.push_str(&String::from_utf8_lossy(&raw));
                text.push('\n');
            }
        }
        if text.len() >= MAX_TEXT {
            super::truncate_on_boundary(&mut text, MAX_TEXT);
            break;
        }
    }
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

fn is_textlike(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".txt",
        ".xml",
        ".json",
        ".csv",
        ".ini",
        ".conf",
        ".config",
        ".env",
        ".properties",
        ".yml",
        ".yaml",
        ".md",
        ".html",
        ".htm",
        ".sql",
        ".ps1",
        ".sh",
        ".bat",
        ".cmd",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Strip XML markup into `out`: tags become spaces, then a small set of XML entities is decoded.
fn strip_xml_into(xml: &str, out: &mut String) {
    let mut in_tag = false;
    let start = out.len();
    for c in xml.chars() {
        match c {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    // Decode entities only in the span we just appended.
    let decoded = decode_entities(&out[start..]);
    out.truncate(start);
    out.push_str(&decoded);
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi) = s[i..].find(';') {
                let ent = &s[i + 1..i + semi];
                let replaced = match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => {
                        ent[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = replaced {
                    out.push(ch);
                    i += semi + 1;
                    continue;
                }
            }
        }
        // Not a recognized entity — copy this byte's char.
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_tags_and_decodes_entities() {
        let mut out = String::new();
        strip_xml_into(
            "<w:p><w:r><w:t>user =</w:t></w:r><w:r><w:t>a&amp;b &lt;x&gt;</w:t></w:r></w:p>",
            &mut out,
        );
        assert!(out.contains("user ="));
        assert!(out.contains("a&b"));
        assert!(out.contains("<x>"));
    }

    #[test]
    fn decodes_numeric_entities() {
        assert_eq!(decode_entities("A&#66;&#x43;"), "ABC");
    }

    #[test]
    fn unknown_entity_is_preserved() {
        assert_eq!(decode_entities("rock & roll"), "rock & roll");
        assert_eq!(decode_entities("a&bogus;b"), "a&bogus;b");
    }
}
