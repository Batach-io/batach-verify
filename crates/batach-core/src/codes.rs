//! Random item codes.
//!
//! Both codes use Crockford base32, which avoids the letters I, L, O and U so
//! that codes typed by hand from a label are hard to get wrong.
//!
//! * Public ID: 16 characters, 80 random bits. Printed as the outer QR.
//! * Secret code: 12 characters, 60 random bits. Printed under the scratch
//!   panel. Never stored in plain text and never written to the log.

use rand::{RngCore, rngs::OsRng};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub const PUBLIC_ID_LEN: usize = 16;
pub const SECRET_CODE_LEN: usize = 12;

fn random_code(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    // 256 is a multiple of 32, so taking the low five bits is unbiased.
    bytes
        .iter()
        .map(|b| ALPHABET[(b & 0x1f) as usize] as char)
        .collect()
}

/// A fresh public ID for an item.
pub fn new_public_id() -> String {
    random_code(PUBLIC_ID_LEN)
}

/// A fresh secret code for an item.
pub fn new_secret_code() -> String {
    random_code(SECRET_CODE_LEN)
}

/// Normalise a code typed or scanned by a person.
///
/// Uppercases, drops spaces and dashes, and maps the look-alike letters that
/// Crockford base32 excludes (O to 0, I and L to 1). Returns `None` if any
/// other character is not in the alphabet.
pub fn normalise(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

/// Format a secret code for printing as three groups of four.
pub fn format_secret(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_have_expected_length_and_alphabet() {
        let id = new_public_id();
        let secret = new_secret_code();
        assert_eq!(id.len(), PUBLIC_ID_LEN);
        assert_eq!(secret.len(), SECRET_CODE_LEN);
        assert_eq!(normalise(&id).as_deref(), Some(id.as_str()));
        assert_eq!(normalise(&secret).as_deref(), Some(secret.as_str()));
    }

    #[test]
    fn normalise_accepts_human_input() {
        assert_eq!(normalise("abcd-efgh oil1").as_deref(), Some("ABCDEFGH0111"));
        assert_eq!(normalise("ABCU"), None);
        assert_eq!(normalise("AB#C"), None);
    }

    #[test]
    fn secrets_format_in_groups_of_four() {
        assert_eq!(format_secret("ABCDEFGHJKMN"), "ABCD-EFGH-JKMN");
    }
}
