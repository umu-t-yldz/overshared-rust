//! Document text extraction (roadmap M-v2.2 A2): pull plain text out of ZIP-based Office files
//! (docx/xlsx/pptx), plain ZIP archives, and PDFs, so the content-rule engine and keyword hunting
//! can see inside binary documents found on shares.
//!
//! Everything here is hand-rolled and dependency-free: [`inflate`] is a from-scratch DEFLATE
//! decompressor, [`zip`] a minimal ZIP reader built on it, and [`ooxml`]/[`pdf`] extract text on
//! top. It is best-effort by design — it recovers selectable text from normally-produced files,
//! not every exotic encoding.

pub mod inflate;
pub mod ooxml;
pub mod pdf;
pub mod zip;

/// Whether a file name looks like a document this module can extract text from.
pub fn is_document(name: &str) -> bool {
    matches!(
        ext(name).as_str(),
        "docx"
            | "docm"
            | "dotx"
            | "xlsx"
            | "xlsm"
            | "xltx"
            | "pptx"
            | "pptm"
            | "potx"
            | "zip"
            | "pdf"
    )
}

/// Extract best-effort plain text from a document's bytes, dispatched by file extension. Returns
/// `None` for non-documents or when nothing readable could be extracted.
pub fn extract_text(name: &str, bytes: &[u8]) -> Option<String> {
    match ext(name).as_str() {
        "docx" | "docm" | "dotx" => ooxml::extract(bytes, ooxml::Kind::Docx),
        "xlsx" | "xlsm" | "xltx" => ooxml::extract(bytes, ooxml::Kind::Xlsx),
        "pptx" | "pptm" | "potx" => ooxml::extract(bytes, ooxml::Kind::Pptx),
        "zip" => ooxml::extract_zip(bytes),
        "pdf" => pdf::extract(bytes),
        _ => None,
    }
}

fn ext(name: &str) -> String {
    name.rsplit('.').next().unwrap_or("").to_ascii_lowercase()
}

/// Truncate a string to at most `max` bytes, stepping back to a UTF-8 char boundary so the
/// truncation never panics (used to bound extracted-text memory).
pub(crate) fn truncate_on_boundary(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_document_recognizes_office_and_pdf() {
        assert!(is_document("report.docx"));
        assert!(is_document("Book1.XLSX"));
        assert!(is_document("deck.pptx"));
        assert!(is_document("archive.zip"));
        assert!(is_document("scan.pdf"));
        assert!(!is_document("notes.txt"));
        assert!(!is_document("noext"));
    }
}
