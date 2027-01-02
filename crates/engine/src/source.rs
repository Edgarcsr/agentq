//! Reads a source file as text, whatever the usual encoding it was saved in.

use std::fs;
use std::path::Path;

/// The text of a file: UTF-8, UTF-16 with a byte order mark, or else Latin-1,
/// common in older Java projects. What matters here, the names of functions and
/// algorithms, is ASCII, so it is right even if the encoding is another one
/// that extends ASCII.
///
/// `None` when the file cannot be opened or is not text, such as a `.ts` video.
pub fn read(path: &Path) -> Option<String> {
    decode(fs::read(path).ok()?)
}

fn decode(bytes: Vec<u8>) -> Option<String> {
    match bytes.as_slice() {
        // The JSON parser rejects a byte order mark.
        [0xEF, 0xBB, 0xBF, text @ ..] if std::str::from_utf8(text).is_ok() => {
            return String::from_utf8(text.to_vec()).ok();
        }
        [0xFF, 0xFE, text @ ..] => return utf16(text, u16::from_le_bytes),
        [0xFE, 0xFF, text @ ..] => return utf16(text, u16::from_be_bytes),
        _ => {}
    }
    match String::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(error) if error.as_bytes().contains(&0) => None,
        // Each byte of Latin-1 is the character with the same number.
        Err(error) => Some(
            error
                .as_bytes()
                .iter()
                .map(|byte| char::from(*byte))
                .collect(),
        ),
    }
}

fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks();
    if !rest.is_empty() {
        return None;
    }
    let units: Vec<u16> = pairs.iter().map(|pair| unit(*pair)).collect();
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_usual_encodings_are_read() {
        let text = "// não\nmd5()";
        let units = || text.encode_utf16();
        let with_mark = |mark: &[u8], rest: Vec<u8>| [mark, &rest].concat();
        for bytes in [
            text.as_bytes().to_vec(),
            with_mark(&[0xEF, 0xBB, 0xBF], text.as_bytes().to_vec()),
            with_mark(&[0xFF, 0xFE], units().flat_map(u16::to_le_bytes).collect()),
            with_mark(&[0xFE, 0xFF], units().flat_map(u16::to_be_bytes).collect()),
            b"// n\xE3o\nmd5()".to_vec(),
        ] {
            assert_eq!(decode(bytes.clone()).as_deref(), Some(text), "{bytes:?}");
        }
    }

    #[test]
    fn what_is_not_text_is_not_read() {
        assert_eq!(decode(vec![0x47, 0x00, 0xFF, 0x10]), None);
        assert_eq!(decode(vec![0xFF, 0xFE, 0x41]), None);
        assert_eq!(read(Path::new("/no/such/file")), None);
    }
}
