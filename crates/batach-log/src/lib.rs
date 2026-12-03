//! The Batach transparency log.
//!
//! * [`merkle`]: RFC 6962 / RFC 9162 tree hashing, proof generation and
//!   proof verification, plus an in-memory tree for tests and the verifier.
//! * [`store`]: the same algorithms over stored perfect-subtree hashes, used
//!   by the database-backed sequencer.
//! * [`tiles`]: C2SP tlog-tiles paths and entry bundles.
//! * [`note`]: C2SP signed notes, checkpoints and witness co-signatures.
//! * [`witness`]: the C2SP tlog-witness `add-checkpoint` protocol.

pub mod merkle;
pub mod note;
pub mod store;
pub mod tiles;
pub mod witness;

pub use merkle::{
    Hash, MemoryTree, empty_root, leaf_hash, node_hash, verify_consistency, verify_inclusion,
};
pub use note::{
    Checkpoint, CosignatureVerifier, Cosigner, Note, NoteError, NoteSignature, NoteSigner,
    NoteVerifier, verify_checkpoint,
};
pub use store::{MissingNode, NodeSource};
