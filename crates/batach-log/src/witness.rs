//! The C2SP tlog-witness `add-checkpoint` protocol.
//!
//! The log POSTs to `<witness URL>/add-checkpoint`:
//!
//! ```text
//! old <size the witness last co-signed>
//! <base64 consistency proof hash>
//! ...
//!
//! <signed checkpoint note>
//! ```
//!
//! The witness answers 200 with its co-signature line(s), or 409 with
//! content type `text/x.tlog.size` and the size it actually holds, so the log
//! can retry with the right proof. Other failures: 404 for a log it does not
//! know, 403 for a bad log signature, 422 for a bad consistency proof, 400 for
//! a malformed request.

use base64::{Engine, engine::general_purpose::STANDARD as B64};

use crate::merkle::{Hash, empty_root, verify_consistency};
use crate::note::{Checkpoint, Cosigner, Note, NoteSignature, NoteVerifier};

pub const SIZE_CONTENT_TYPE: &str = "text/x.tlog.size";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddCheckpoint {
    pub old_size: u64,
    pub proof: Vec<Hash>,
    /// The full signed checkpoint note.
    pub checkpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    #[error("malformed request: {0}")]
    BadRequest(&'static str),
    #[error("unknown log")]
    UnknownLog,
    #[error("log signature invalid")]
    BadSignature,
    #[error("witness holds size {0}")]
    Conflict(u64),
    #[error("consistency proof invalid")]
    BadProof,
}

impl WitnessError {
    pub fn status(&self) -> u16 {
        match self {
            WitnessError::BadRequest(_) => 400,
            WitnessError::UnknownLog => 404,
            WitnessError::BadSignature => 403,
            WitnessError::Conflict(_) => 409,
            WitnessError::BadProof => 422,
        }
    }
}

impl AddCheckpoint {
    pub fn render(&self) -> String {
        let mut s = format!("old {}\n", self.old_size);
        for h in &self.proof {
            s.push_str(&B64.encode(h));
            s.push('\n');
        }
        s.push('\n');
        s.push_str(&self.checkpoint);
        s
    }

    pub fn parse(body: &str) -> Result<Self, WitnessError> {
        let (head, checkpoint) = body
            .split_once("\n\n")
            .ok_or(WitnessError::BadRequest("missing blank line"))?;
        let mut lines = head.split('\n');
        let old_size = lines
            .next()
            .and_then(|l| l.strip_prefix("old "))
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or(WitnessError::BadRequest("old line"))?;
        let mut proof = Vec::new();
        for l in lines {
            let raw = B64
                .decode(l)
                .map_err(|_| WitnessError::BadRequest("proof hash"))?;
            proof.push(
                raw.try_into()
                    .map_err(|_| WitnessError::BadRequest("proof hash length"))?,
            );
            if proof.len() > 63 {
                return Err(WitnessError::BadRequest("proof too long"));
            }
        }
        Ok(Self {
            old_size,
            proof,
            checkpoint: checkpoint.to_string(),
        })
    }
}

/// Parse a witness's 200 response body into its signature lines.
pub fn parse_cosignatures(body: &str) -> Result<Vec<NoteSignature>, crate::note::NoteError> {
    body.split('\n')
        .filter(|l| !l.is_empty())
        .map(NoteSignature::parse_line)
        .collect()
}

/// Witness-side processing. `log` is the verifier for the checkpoint's
/// origin (found by the caller from the note's first line); `latest` is the
/// size and root this witness last co-signed for that log, if any.
///
/// On success returns the new checkpoint (which the caller must persist as
/// its latest, atomically with the size check) and the co-signature.
pub fn process(
    req: &AddCheckpoint,
    log: Option<&NoteVerifier>,
    latest: Option<(u64, Hash)>,
    cosigner: &Cosigner,
    now_secs: u64,
) -> Result<(Checkpoint, NoteSignature), WitnessError> {
    let note =
        Note::parse(&req.checkpoint).map_err(|_| WitnessError::BadRequest("checkpoint note"))?;
    let cp =
        Checkpoint::parse(&note.text).map_err(|_| WitnessError::BadRequest("checkpoint body"))?;
    let log = log.ok_or(WitnessError::UnknownLog)?;
    if log.name() != cp.origin {
        return Err(WitnessError::UnknownLog);
    }
    if !log.verify(&note) {
        return Err(WitnessError::BadSignature);
    }
    let (known_size, known_root) = latest.unwrap_or((0, empty_root()));
    if req.old_size != known_size {
        return Err(WitnessError::Conflict(known_size));
    }
    if cp.size < known_size {
        return Err(WitnessError::BadRequest("checkpoint smaller than old size"));
    }
    if cp.size == known_size {
        if cp.root != known_root || !req.proof.is_empty() {
            return Err(WitnessError::BadProof);
        }
    } else if !verify_consistency(known_size, cp.size, &known_root, &cp.root, &req.proof) {
        return Err(WitnessError::BadProof);
    }
    let sig = cosigner.cosignature(&note.text, now_secs);
    Ok((cp, sig))
}

/// The origin line of a signed checkpoint, used to look up the log's key.
pub fn origin_of(checkpoint: &str) -> Option<&str> {
    checkpoint.split('\n').next().filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::MemoryTree;
    use crate::note::NoteSigner;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn signed(log: &NoteSigner, t: &MemoryTree, size: u64) -> String {
        let cp = Checkpoint {
            origin: "log.test/v1".into(),
            size,
            root: t.root_at(size).expect("root"),
        };
        let mut n = Note::new(cp.body()).expect("note");
        log.sign(&mut n);
        n.render()
    }

    #[test]
    fn witness_follows_log_and_rejects_forks() {
        let log = NoteSigner::new("log.test/v1", SigningKey::generate(&mut OsRng)).expect("log");
        let w = Cosigner::new("witness.test", SigningKey::generate(&mut OsRng)).expect("w");
        let v = log.verifier();
        let mut t = MemoryTree::new();
        for i in 0..10 {
            t.append(format!("e{i}").as_bytes());
        }

        // First contact: old 0, no proof.
        let req = AddCheckpoint {
            old_size: 0,
            proof: vec![],
            checkpoint: signed(&log, &t, 5),
        };
        let req = AddCheckpoint::parse(&req.render()).expect("round trip");
        let (cp, sig) = process(&req, Some(&v), None, &w, 100).expect("first");
        let mut note = Note::parse(&req.checkpoint).expect("note");
        note.signatures.push(sig.clone());
        assert_eq!(w.verifier().verify(&note), Some(100));
        assert_eq!(parse_cosignatures(&sig.line()).expect("parse"), vec![sig]);

        // Wrong old size: conflict tells the log what the witness holds.
        let latest = Some((cp.size, cp.root));
        let bad = AddCheckpoint {
            old_size: 3,
            proof: vec![],
            checkpoint: signed(&log, &t, 10),
        };
        assert_eq!(
            process(&bad, Some(&v), latest, &w, 101),
            Err(WitnessError::Conflict(5))
        );

        // Correct consistency proof is accepted.
        let good = AddCheckpoint {
            old_size: 5,
            proof: t.consistency_proof(5, 10).expect("proof"),
            checkpoint: signed(&log, &t, 10),
        };
        assert!(process(&good, Some(&v), latest, &w, 102).is_ok());

        // A forked tree of the same size fails the proof.
        let mut fork = MemoryTree::new();
        for i in 0..10 {
            fork.append(
                if i == 2 {
                    b"evil".to_vec()
                } else {
                    format!("e{i}").into_bytes()
                }
                .as_slice(),
            );
        }
        let forked = AddCheckpoint {
            old_size: 5,
            proof: fork.consistency_proof(5, 10).expect("proof"),
            checkpoint: signed(&log, &fork, 10),
        };
        assert_eq!(
            process(&forked, Some(&v), latest, &w, 103),
            Err(WitnessError::BadProof)
        );

        // Unknown log and bad signature.
        let other =
            NoteSigner::new("log.test/v1", SigningKey::generate(&mut OsRng)).expect("other");
        let spoof = AddCheckpoint {
            old_size: 5,
            proof: good.proof.clone(),
            checkpoint: signed(&other, &t, 10),
        };
        assert_eq!(
            process(&spoof, Some(&v), latest, &w, 104),
            Err(WitnessError::BadSignature)
        );
        assert_eq!(
            process(&good, None, latest, &w, 104),
            Err(WitnessError::UnknownLog)
        );
        assert_eq!(origin_of(&good.checkpoint), Some("log.test/v1"));
    }

    #[test]
    fn vkeys_round_trip() {
        let w = Cosigner::new("witness.test", SigningKey::generate(&mut OsRng)).expect("w");
        let vk = w.verifier().vkey();
        let parsed = crate::note::CosignatureVerifier::from_vkey(&vk).expect("parse");
        assert_eq!(parsed.vkey(), vk);
        assert!(
            NoteVerifier::from_vkey(&vk).is_err(),
            "algorithm byte must match"
        );
    }
}
