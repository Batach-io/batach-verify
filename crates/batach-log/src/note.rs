//! Checkpoints, signed notes and witness co-signatures.
//!
//! Formats follow the C2SP specifications:
//!
//! * `tlog-checkpoint`: the checkpoint body is
//!   `<origin>\n<tree size>\n<base64 root hash>\n`.
//! * `signed-note`: the body is followed by a blank line and one line per
//!   signature, `— <key name> <base64(key hash || signature)>`.
//!   Ed25519 keys use algorithm byte 0x01.
//! * `tlog-cosignature`: witnesses sign
//!   `cosignature/v1\ntime <unix seconds>\n<checkpoint body>` and publish
//!   `key hash || timestamp (8 bytes, big-endian) || signature`.
//!   Algorithm byte 0x04.
//!
//! These were written from the specifications. Before production they must
//! be cross-tested against the reference Go implementations
//! (golang.org/x/mod/sumdb/note and the transparency-dev witness), so that
//! standard witnesses accept Batach checkpoints.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::merkle::Hash;

const ALG_ED25519: u8 = 0x01;
const ALG_COSIGNATURE_V1: u8 = 0x04;
const SIG_PREFIX: &str = "\u{2014} ";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoteError {
    #[error("note text must be non-empty and end with a newline")]
    BadText,
    #[error("note has no signature block")]
    NoSignatures,
    #[error("malformed signature line: {0}")]
    BadSignatureLine(String),
    #[error("malformed checkpoint: {0}")]
    BadCheckpoint(&'static str),
    #[error("malformed verifier key")]
    BadKey,
    #[error("the log's own signature is missing or invalid")]
    LogSignatureInvalid,
    #[error("only {got} of the required {need} witness co-signatures are valid")]
    NotEnoughWitnesses { got: usize, need: usize },
}

fn key_hash(name: &str, alg: u8, key: &VerifyingKey) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update([alg]);
    h.update(key.as_bytes());
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

fn hex4(h: &[u8; 4]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn render_vkey(name: &str, alg: u8, key: &VerifyingKey, hash: &[u8; 4]) -> String {
    let mut raw = vec![alg];
    raw.extend_from_slice(key.as_bytes());
    format!("{}+{}+{}", name, hex4(hash), B64.encode(raw))
}

fn parse_vkey(vkey: &str, alg: u8) -> Result<(String, VerifyingKey, [u8; 4]), NoteError> {
    let mut parts = vkey.trim().splitn(3, '+');
    let (Some(name), Some(hash_hex), Some(b64)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(NoteError::BadKey);
    };
    let raw = B64.decode(b64).map_err(|_| NoteError::BadKey)?;
    if raw.len() != 33 || raw[0] != alg || !valid_name(name) {
        return Err(NoteError::BadKey);
    }
    let bytes: [u8; 32] = raw[1..].try_into().map_err(|_| NoteError::BadKey)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| NoteError::BadKey)?;
    let hash = key_hash(name, alg, &key);
    if hex4(&hash) != hash_hex {
        return Err(NoteError::BadKey);
    }
    Ok((name.to_string(), key, hash))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains([' ', '+', '\n', '\t'])
}

/// A checkpoint: the signed statement of the log's size and root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
}

impl Checkpoint {
    pub fn body(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            B64.encode(self.root)
        )
    }

    pub fn parse(body: &str) -> Result<Self, NoteError> {
        let mut lines = body.split('\n');
        let origin = lines
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(NoteError::BadCheckpoint("origin"))?;
        let size = lines
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(NoteError::BadCheckpoint("size"))?;
        let root_bytes = lines
            .next()
            .and_then(|s| B64.decode(s).ok())
            .ok_or(NoteError::BadCheckpoint("root"))?;
        let root: Hash = root_bytes
            .try_into()
            .map_err(|_| NoteError::BadCheckpoint("root length"))?;
        Ok(Self {
            origin: origin.to_string(),
            size,
            root,
        })
    }
}

/// One signature line in a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub key_hash: [u8; 4],
    pub data: Vec<u8>,
}

impl NoteSignature {
    /// The signature as one note line, ending in a newline.
    pub fn line(&self) -> String {
        let mut raw = self.key_hash.to_vec();
        raw.extend_from_slice(&self.data);
        format!("{SIG_PREFIX}{} {}\n", self.name, B64.encode(raw))
    }

    /// Parse one signature line (without its trailing newline).
    pub fn parse_line(line: &str) -> Result<Self, NoteError> {
        let bad = || NoteError::BadSignatureLine(line.to_string());
        let rest = line.strip_prefix(SIG_PREFIX).ok_or_else(bad)?;
        let (name, b64) = rest.split_once(' ').ok_or_else(bad)?;
        let raw = B64.decode(b64).map_err(|_| bad())?;
        if raw.len() < 5 || !valid_name(name) {
            return Err(bad());
        }
        Ok(Self {
            name: name.to_string(),
            key_hash: [raw[0], raw[1], raw[2], raw[3]],
            data: raw[4..].to_vec(),
        })
    }
}

/// A parsed signed note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    pub signatures: Vec<NoteSignature>,
}

impl Note {
    pub fn new(text: impl Into<String>) -> Result<Self, NoteError> {
        let text = text.into();
        if text.is_empty() || !text.ends_with('\n') {
            return Err(NoteError::BadText);
        }
        Ok(Self {
            text,
            signatures: Vec::new(),
        })
    }

    pub fn parse(s: &str) -> Result<Self, NoteError> {
        let split = s.rfind("\n\n").ok_or(NoteError::NoSignatures)?;
        let text = &s[..split + 1];
        let block = &s[split + 2..];
        let mut signatures = Vec::new();
        for line in block.split('\n').filter(|l| !l.is_empty()) {
            signatures.push(NoteSignature::parse_line(line)?);
        }
        if signatures.is_empty() {
            return Err(NoteError::NoSignatures);
        }
        Ok(Self {
            text: text.to_string(),
            signatures,
        })
    }

    pub fn render(&self) -> String {
        let mut out = self.text.clone();
        out.push('\n');
        for s in &self.signatures {
            out.push_str(&s.line());
        }
        out
    }
}

/// Signs notes with an Ed25519 key, for example the log's checkpoint key.
pub struct NoteSigner {
    name: String,
    key: SigningKey,
    hash: [u8; 4],
}

impl NoteSigner {
    pub fn new(name: &str, key: SigningKey) -> Result<Self, NoteError> {
        if !valid_name(name) {
            return Err(NoteError::BadKey);
        }
        let hash = key_hash(name, ALG_ED25519, &key.verifying_key());
        Ok(Self {
            name: name.to_string(),
            key,
            hash,
        })
    }

    pub fn sign(&self, note: &mut Note) {
        let sig = self.key.sign(note.text.as_bytes());
        note.signatures.push(NoteSignature {
            name: self.name.clone(),
            key_hash: self.hash,
            data: sig.to_bytes().to_vec(),
        });
    }

    pub fn verifier(&self) -> NoteVerifier {
        NoteVerifier {
            name: self.name.clone(),
            key: self.key.verifying_key(),
            hash: self.hash,
        }
    }
}

/// Verifies note signatures from one named Ed25519 key.
#[derive(Debug, Clone)]
pub struct NoteVerifier {
    name: String,
    key: VerifyingKey,
    hash: [u8; 4],
}

impl NoteVerifier {
    pub fn new(name: &str, key: VerifyingKey) -> Result<Self, NoteError> {
        if !valid_name(name) {
            return Err(NoteError::BadKey);
        }
        Ok(Self {
            name: name.to_string(),
            key,
            hash: key_hash(name, ALG_ED25519, &key),
        })
    }

    /// Wrap a signature made elsewhere (for example by a key service) over
    /// the note text as a signature line for this key.
    pub fn signature(&self, sig: [u8; 64]) -> NoteSignature {
        NoteSignature {
            name: self.name.clone(),
            key_hash: self.hash,
            data: sig.to_vec(),
        }
    }

    /// Parse a verifier key string: `<name>+<hex key hash>+<base64(0x01 || public key)>`.
    pub fn from_vkey(vkey: &str) -> Result<Self, NoteError> {
        let (name, key, hash) = parse_vkey(vkey, ALG_ED25519)?;
        Ok(Self { name, key, hash })
    }

    pub fn vkey(&self) -> String {
        render_vkey(&self.name, ALG_ED25519, &self.key, &self.hash)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn verify(&self, note: &Note) -> bool {
        note.signatures.iter().any(|s| {
            s.name == self.name
                && s.key_hash == self.hash
                && <[u8; 64]>::try_from(s.data.as_slice())
                    .map(|b| {
                        self.key
                            .verify(note.text.as_bytes(), &Signature::from_bytes(&b))
                            .is_ok()
                    })
                    .unwrap_or(false)
        })
    }
}

fn cosigned_message(timestamp: u64, checkpoint_body: &str) -> Vec<u8> {
    format!("cosignature/v1\ntime {timestamp}\n{checkpoint_body}").into_bytes()
}

/// A witness's co-signing key. Batach does not run witnesses; this exists so
/// tests and local development can simulate them.
pub struct Cosigner {
    name: String,
    key: SigningKey,
    hash: [u8; 4],
}

impl Cosigner {
    pub fn new(name: &str, key: SigningKey) -> Result<Self, NoteError> {
        if !valid_name(name) {
            return Err(NoteError::BadKey);
        }
        let hash = key_hash(name, ALG_COSIGNATURE_V1, &key.verifying_key());
        Ok(Self {
            name: name.to_string(),
            key,
            hash,
        })
    }

    /// Co-sign a checkpoint body, returning the signature line's contents.
    pub fn cosignature(&self, checkpoint_body: &str, timestamp: u64) -> NoteSignature {
        let sig = self.key.sign(&cosigned_message(timestamp, checkpoint_body));
        let mut data = timestamp.to_be_bytes().to_vec();
        data.extend_from_slice(&sig.to_bytes());
        NoteSignature {
            name: self.name.clone(),
            key_hash: self.hash,
            data,
        }
    }

    pub fn cosign(&self, note: &mut Note, timestamp: u64) {
        let sig = self.cosignature(&note.text, timestamp);
        note.signatures.push(sig);
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn verifier(&self) -> CosignatureVerifier {
        CosignatureVerifier {
            name: self.name.clone(),
            key: self.key.verifying_key(),
            hash: self.hash,
        }
    }
}

/// Verifies one witness's co-signature on a checkpoint.
#[derive(Debug, Clone)]
pub struct CosignatureVerifier {
    name: String,
    key: VerifyingKey,
    hash: [u8; 4],
}

impl CosignatureVerifier {
    pub fn new(name: &str, key: VerifyingKey) -> Result<Self, NoteError> {
        if !valid_name(name) {
            return Err(NoteError::BadKey);
        }
        Ok(Self {
            name: name.to_string(),
            key,
            hash: key_hash(name, ALG_COSIGNATURE_V1, &key),
        })
    }

    /// Parse a witness verifier key: `<name>+<hex key hash>+<base64(0x04 || public key)>`.
    pub fn from_vkey(vkey: &str) -> Result<Self, NoteError> {
        let (name, key, hash) = parse_vkey(vkey, ALG_COSIGNATURE_V1)?;
        Ok(Self { name, key, hash })
    }

    pub fn vkey(&self) -> String {
        render_vkey(&self.name, ALG_COSIGNATURE_V1, &self.key, &self.hash)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the co-signing timestamp if this witness validly co-signed.
    pub fn verify(&self, note: &Note) -> Option<u64> {
        note.signatures.iter().find_map(|s| {
            if s.name != self.name || s.key_hash != self.hash || s.data.len() != 72 {
                return None;
            }
            let ts = u64::from_be_bytes(s.data[..8].try_into().ok()?);
            let sig: [u8; 64] = s.data[8..].try_into().ok()?;
            self.key
                .verify(
                    &cosigned_message(ts, &note.text),
                    &Signature::from_bytes(&sig),
                )
                .ok()
                .map(|_| ts)
        })
    }
}

/// Parse and fully check a published checkpoint: the log's own signature
/// and at least `threshold` valid witness co-signatures.
pub fn verify_checkpoint(
    signed: &str,
    log: &NoteVerifier,
    witnesses: &[CosignatureVerifier],
    threshold: usize,
) -> Result<Checkpoint, NoteError> {
    let note = Note::parse(signed)?;
    if !log.verify(&note) {
        return Err(NoteError::LogSignatureInvalid);
    }
    let got = witnesses
        .iter()
        .filter(|w| w.verify(&note).is_some())
        .count();
    if got < threshold {
        return Err(NoteError::NotEnoughWitnesses {
            got,
            need: threshold,
        });
    }
    Checkpoint::parse(&note.text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn checkpoint() -> Checkpoint {
        Checkpoint {
            origin: "log.batach.io/v1".into(),
            size: 42,
            root: [7u8; 32],
        }
    }

    fn setup() -> (NoteSigner, Vec<Cosigner>) {
        let log =
            NoteSigner::new("log.batach.io/v1", SigningKey::generate(&mut OsRng)).expect("log");
        let witnesses = ["witness-a", "witness-b", "witness-c"]
            .iter()
            .map(|n| Cosigner::new(n, SigningKey::generate(&mut OsRng)).expect("witness"))
            .collect();
        (log, witnesses)
    }

    #[test]
    fn checkpoint_body_round_trips() {
        let c = checkpoint();
        assert_eq!(Checkpoint::parse(&c.body()).expect("parse"), c);
    }

    #[test]
    fn two_of_three_witnesses_is_enough_and_one_is_not() {
        let (log, w) = setup();
        let verifiers: Vec<_> = w.iter().map(Cosigner::verifier).collect();

        let mut note = Note::new(checkpoint().body()).expect("note");
        log.sign(&mut note);
        w[0].cosign(&mut note, 1_700_000_000);
        let one = note.render();
        assert_eq!(
            verify_checkpoint(&one, &log.verifier(), &verifiers, 2),
            Err(NoteError::NotEnoughWitnesses { got: 1, need: 2 })
        );

        w[2].cosign(&mut note, 1_700_000_001);
        let two = note.render();
        assert_eq!(
            verify_checkpoint(&two, &log.verifier(), &verifiers, 2),
            Ok(checkpoint())
        );
    }

    #[test]
    fn altered_checkpoint_is_rejected() {
        let (log, w) = setup();
        let mut note = Note::new(checkpoint().body()).expect("note");
        log.sign(&mut note);
        w[0].cosign(&mut note, 1);
        let tampered = note.render().replacen("\n42\n", "\n43\n", 1);
        assert_eq!(
            verify_checkpoint(&tampered, &log.verifier(), &[w[0].verifier()], 1),
            Err(NoteError::LogSignatureInvalid)
        );
    }

    #[test]
    fn vkey_round_trips() {
        let (log, _) = setup();
        let v = log.verifier();
        let back = NoteVerifier::from_vkey(&v.vkey()).expect("parse vkey");
        assert_eq!(back.vkey(), v.vkey());
    }
}
