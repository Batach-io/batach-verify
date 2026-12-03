//! Commitments to secret codes.
//!
//! The public log holds, for every item, a commitment to its secret code
//! instead of the code itself:
//!
//! ```text
//! commitment = Argon2id(secret_code, salt = "batach-item-v1:" || public_id)
//! ```
//!
//! Argon2id is deliberately slow and memory-hard, and the salt differs for
//! every item, so recovering secret codes from the published log would mean
//! attacking each item separately at great cost.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};

const SALT_PREFIX: &str = "batach-item-v1:";

/// Argon2id cost parameters. Recorded in each batch so they can be raised
/// for future batches without breaking old ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CommitmentParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Number of passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl CommitmentParams {
    /// Production default: the OWASP baseline for Argon2id.
    pub const DEFAULT: Self = Self {
        m_kib: 19_456,
        t: 2,
        p: 1,
    };
    /// Cheap parameters for unit tests only. Never use for real batches.
    pub const INSECURE_TEST: Self = Self {
        m_kib: 256,
        t: 1,
        p: 1,
    };
}

impl Default for CommitmentParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CommitmentError {
    #[error("invalid Argon2 parameters: {0}")]
    Params(String),
    #[error("Argon2 hashing failed: {0}")]
    Hash(String),
}

/// Compute the commitment for an item's secret code. Returns 32 bytes.
pub fn commit(
    public_id: &str,
    secret_code: &str,
    params: CommitmentParams,
) -> Result<[u8; 32], CommitmentError> {
    let p = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|e| CommitmentError::Params(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let salt = format!("{SALT_PREFIX}{public_id}");
    let mut out = [0u8; 32];
    argon
        .hash_password_into(secret_code.as_bytes(), salt.as_bytes(), &mut out)
        .map_err(|e| CommitmentError::Hash(e.to_string()))?;
    Ok(out)
}

/// Commitment encoded as base64, the form stored in batch item lists.
pub fn commit_b64(
    public_id: &str,
    secret_code: &str,
    params: CommitmentParams,
) -> Result<String, CommitmentError> {
    Ok(B64.encode(commit(public_id, secret_code, params)?))
}

/// Check a revealed secret code against a stored commitment.
pub fn check(
    public_id: &str,
    secret_code: &str,
    expected: &[u8; 32],
    params: CommitmentParams,
) -> Result<bool, CommitmentError> {
    Ok(&commit(public_id, secret_code, params)? == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: CommitmentParams = CommitmentParams::INSECURE_TEST;

    #[test]
    fn correct_code_matches_and_wrong_code_does_not() {
        let c = commit("PUBLICID00000001", "SECRET000001", P).expect("commit");
        assert!(check("PUBLICID00000001", "SECRET000001", &c, P).expect("check"));
        assert!(!check("PUBLICID00000001", "SECRET000002", &c, P).expect("check"));
    }

    #[test]
    fn same_secret_on_different_items_gives_different_commitments() {
        let a = commit("PUBLICID00000001", "SECRET000001", P).expect("commit");
        let b = commit("PUBLICID00000002", "SECRET000001", P).expect("commit");
        assert_ne!(a, b);
    }
}
