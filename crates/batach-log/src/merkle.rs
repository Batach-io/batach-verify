//! Merkle tree hashing and proofs, following RFC 6962 section 2.1 for proof
//! generation and RFC 9162 section 2.1 for proof verification.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// Hash of a leaf: SHA-256(0x00 || data).
pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(data);
    h.finalize().into()
}

/// Hash of an interior node: SHA-256(0x01 || left || right).
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Root of the empty tree: SHA-256 of the empty string.
pub fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

/// Largest power of two strictly less than `n`. Requires `n > 1`.
fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash over leaf hashes.
fn mth(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

fn path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split_point(n);
    if m < k {
        let mut p = path(m, &leaves[..k]);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = path(m - k, &leaves[k..]);
        p.push(mth(&leaves[..k]));
        p
    }
}

fn subproof(m: usize, leaves: &[Hash], complete: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![mth(leaves)]
        };
    }
    let k = split_point(n);
    if m <= k {
        let mut p = subproof(m, &leaves[..k], complete);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = subproof(m - k, &leaves[k..], false);
        p.push(mth(&leaves[..k]));
        p
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TreeError {
    #[error("index {index} is outside a tree of size {size}")]
    OutOfRange { index: u64, size: u64 },
    #[error("tree size {size} is larger than the {len} leaves held")]
    TooLarge { size: u64, len: u64 },
    #[error("first size {first} is larger than second size {second}")]
    BadRange { first: u64, second: u64 },
}

/// An append-only tree held in memory as leaf hashes.
#[derive(Debug, Default, Clone)]
pub struct MemoryTree {
    leaves: Vec<Hash>,
}

impl MemoryTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append raw leaf data. Returns the new leaf's index.
    pub fn append(&mut self, data: &[u8]) -> u64 {
        self.leaves.push(leaf_hash(data));
        (self.leaves.len() - 1) as u64
    }

    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn leaf(&self, index: u64) -> Option<Hash> {
        self.leaves.get(index as usize).copied()
    }

    fn prefix(&self, size: u64) -> Result<&[Hash], TreeError> {
        if size > self.size() {
            return Err(TreeError::TooLarge {
                size,
                len: self.size(),
            });
        }
        Ok(&self.leaves[..size as usize])
    }

    /// Root of the tree as it was at `size` leaves.
    pub fn root_at(&self, size: u64) -> Result<Hash, TreeError> {
        Ok(mth(self.prefix(size)?))
    }

    pub fn root(&self) -> Hash {
        mth(&self.leaves)
    }

    /// Proof that leaf `index` is in the tree of `size` leaves.
    pub fn inclusion_proof(&self, index: u64, size: u64) -> Result<Vec<Hash>, TreeError> {
        if index >= size {
            return Err(TreeError::OutOfRange { index, size });
        }
        Ok(path(index as usize, self.prefix(size)?))
    }

    /// Proof that the tree of `second` leaves extends the tree of `first`.
    pub fn consistency_proof(&self, first: u64, second: u64) -> Result<Vec<Hash>, TreeError> {
        if first > second {
            return Err(TreeError::BadRange { first, second });
        }
        let leaves = self.prefix(second)?;
        if first == 0 || first == second {
            return Ok(Vec::new());
        }
        Ok(subproof(first as usize, leaves, true))
    }
}

/// Verify an inclusion proof (RFC 9162 section 2.1.3.2).
pub fn verify_inclusion(index: u64, size: u64, leaf: &Hash, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnode, mut snode) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r == *root
}

/// Verify a consistency proof (RFC 9162 section 2.1.4.2).
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &Hash,
    second_root: &Hash,
    proof: &[Hash],
) -> bool {
    if first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if first == 0 {
        return proof.is_empty();
    }
    if proof.is_empty() {
        return false;
    }
    let mut path = Vec::with_capacity(proof.len() + 1);
    if first.is_power_of_two() {
        path.push(*first_root);
    }
    path.extend_from_slice(proof);

    let (mut fnode, mut snode) = (first - 1, second - 1);
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    fr == *first_root && sr == *second_root && snode == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(n: u64) -> MemoryTree {
        let mut t = MemoryTree::new();
        for i in 0..n {
            t.append(format!("leaf {i}").as_bytes());
        }
        t
    }

    #[test]
    fn empty_and_single_leaf_roots() {
        assert_eq!(MemoryTree::new().root(), empty_root());
        let t = tree(1);
        assert_eq!(t.root(), leaf_hash(b"leaf 0"));
    }

    #[test]
    fn known_answer_for_two_leaves() {
        let t = tree(2);
        let expected = node_hash(&leaf_hash(b"leaf 0"), &leaf_hash(b"leaf 1"));
        assert_eq!(t.root(), expected);
    }

    #[test]
    fn every_inclusion_proof_verifies_up_to_64_leaves() {
        let t = tree(64);
        for size in 1..=64 {
            let root = t.root_at(size).expect("root");
            for i in 0..size {
                let proof = t.inclusion_proof(i, size).expect("proof");
                let leaf = t.leaf(i).expect("leaf");
                assert!(
                    verify_inclusion(i, size, &leaf, &proof, &root),
                    "i={i} size={size}"
                );
            }
        }
    }

    #[test]
    fn inclusion_proof_rejects_wrong_leaf_index_or_root() {
        let t = tree(13);
        let root = t.root();
        let proof = t.inclusion_proof(5, 13).expect("proof");
        let leaf = t.leaf(5).expect("leaf");
        assert!(!verify_inclusion(
            5,
            13,
            &leaf_hash(b"forged"),
            &proof,
            &root
        ));
        assert!(!verify_inclusion(6, 13, &leaf, &proof, &root));
        assert!(!verify_inclusion(5, 13, &leaf, &proof, &leaf_hash(b"x")));
        // The claimed size is not authenticated by the proof itself: proofs
        // for leaf 5 have the same shape at sizes 13 and 14. The signed
        // checkpoint binds size to root, so callers must take the size from
        // a verified checkpoint, never from the client.
        let other_root = tree(14).root();
        assert!(!verify_inclusion(5, 14, &leaf, &proof, &other_root));
    }

    #[test]
    fn every_consistency_proof_verifies_up_to_48_leaves() {
        let t = tree(48);
        for second in 1..=48 {
            let sr = t.root_at(second).expect("root");
            for first in 0..=second {
                let fr = t.root_at(first).expect("root");
                let proof = t.consistency_proof(first, second).expect("proof");
                assert!(
                    verify_consistency(first, second, &fr, &sr, &proof),
                    "first={first} second={second}"
                );
            }
        }
    }

    #[test]
    fn rewritten_history_fails_consistency() {
        let honest = tree(20);
        let mut forked = MemoryTree::new();
        for i in 0..20 {
            let data = if i == 3 {
                "tampered".to_string()
            } else {
                format!("leaf {i}")
            };
            forked.append(data.as_bytes());
        }
        let old_root = honest.root_at(10).expect("root");
        let proof = forked.consistency_proof(10, 20).expect("proof");
        assert!(!verify_consistency(
            10,
            20,
            &old_root,
            &forked.root(),
            &proof
        ));
    }
}
