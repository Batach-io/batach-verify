//! Tree algorithms over stored perfect-subtree hashes.
//!
//! A production log cannot keep every leaf in memory and recompute subtrees
//! for each proof. Instead it stores, once, the hash of every complete
//! power-of-two subtree as leaves arrive: node `(level, index)` covers
//! leaves `[index << level, (index + 1) << level)`. Any root or proof then
//! needs only O(log n) stored nodes. The results are identical to
//! [`crate::merkle::MemoryTree`]; tests check that for every size.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

use crate::merkle::{Hash, empty_root, node_hash};

/// A node the store was asked for but does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("missing tree node at level {level}, index {index}")]
pub struct MissingNode {
    pub level: u8,
    pub index: u64,
}

pub trait NodeSource {
    fn node(&self, level: u8, index: u64) -> Option<Hash>;
}

impl NodeSource for HashMap<(u8, u64), Hash> {
    fn node(&self, level: u8, index: u64) -> Option<Hash> {
        self.get(&(level, index)).copied()
    }
}

fn get(src: &dyn NodeSource, level: u8, index: u64) -> Result<Hash, MissingNode> {
    src.node(level, index).ok_or(MissingNode { level, index })
}

/// The nodes that become complete when leaf `index` (with hash `leaf`) is
/// appended, including the leaf itself at level 0. `src` must already hold
/// every node completed by earlier leaves.
pub fn nodes_completed_by(
    index: u64,
    leaf: Hash,
    src: &dyn NodeSource,
) -> Result<Vec<(u8, u64, Hash)>, MissingNode> {
    let mut out = vec![(0u8, index, leaf)];
    let (mut level, mut idx, mut h) = (0u8, index, leaf);
    while idx & 1 == 1 {
        let left = get(src, level, idx - 1)?;
        h = node_hash(&left, &h);
        level += 1;
        idx >>= 1;
        out.push((level, idx, h));
    }
    Ok(out)
}

fn split_point(n: u64) -> u64 {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash of leaves `[start, end)`. Ranges produced by the RFC 6962
/// decomposition are always aligned, so they resolve to stored nodes.
fn range_hash(start: u64, end: u64, src: &dyn NodeSource) -> Result<Hash, MissingNode> {
    let n = end - start;
    if n == 0 {
        return Ok(empty_root());
    }
    if n.is_power_of_two() && start.is_multiple_of(n) {
        return get(src, n.trailing_zeros() as u8, start / n);
    }
    let k = split_point(n);
    Ok(node_hash(
        &range_hash(start, start + k, src)?,
        &range_hash(start + k, end, src)?,
    ))
}

/// Root of the tree with `size` leaves.
pub fn root(size: u64, src: &dyn NodeSource) -> Result<Hash, MissingNode> {
    range_hash(0, size, src)
}

fn path(m: u64, start: u64, end: u64, src: &dyn NodeSource) -> Result<Vec<Hash>, MissingNode> {
    let n = end - start;
    if n <= 1 {
        return Ok(Vec::new());
    }
    let k = split_point(n);
    if m < k {
        let mut p = path(m, start, start + k, src)?;
        p.push(range_hash(start + k, end, src)?);
        Ok(p)
    } else {
        let mut p = path(m - k, start + k, end, src)?;
        p.push(range_hash(start, start + k, src)?);
        Ok(p)
    }
}

fn subproof(
    m: u64,
    start: u64,
    end: u64,
    complete: bool,
    src: &dyn NodeSource,
) -> Result<Vec<Hash>, MissingNode> {
    let n = end - start;
    if m == n {
        return Ok(if complete {
            Vec::new()
        } else {
            vec![range_hash(start, end, src)?]
        });
    }
    let k = split_point(n);
    if m <= k {
        let mut p = subproof(m, start, start + k, complete, src)?;
        p.push(range_hash(start + k, end, src)?);
        Ok(p)
    } else {
        let mut p = subproof(m - k, start + k, end, false, src)?;
        p.push(range_hash(start, start + k, src)?);
        Ok(p)
    }
}

/// Inclusion proof for leaf `index` in the tree of `size` leaves.
/// The caller must check `index < size`.
pub fn inclusion_proof(
    index: u64,
    size: u64,
    src: &dyn NodeSource,
) -> Result<Vec<Hash>, MissingNode> {
    path(index, 0, size, src)
}

/// Consistency proof between trees of `first` and `second` leaves.
/// The caller must check `first <= second`.
pub fn consistency_proof(
    first: u64,
    second: u64,
    src: &dyn NodeSource,
) -> Result<Vec<Hash>, MissingNode> {
    if first == 0 || first == second {
        return Ok(Vec::new());
    }
    subproof(first, 0, second, true, src)
}

/// Runs `f` against a source that records which nodes it asks for, so a
/// database-backed caller can fetch them all in one query before running
/// the real computation.
pub fn nodes_needed(f: impl FnOnce(&dyn NodeSource)) -> BTreeSet<(u8, u64)> {
    struct Recorder(RefCell<BTreeSet<(u8, u64)>>);
    impl NodeSource for Recorder {
        fn node(&self, level: u8, index: u64) -> Option<Hash> {
            self.0.borrow_mut().insert((level, index));
            Some([0u8; 32])
        }
    }
    let r = Recorder(RefCell::new(BTreeSet::new()));
    f(&r);
    r.0.into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{MemoryTree, leaf_hash, verify_consistency, verify_inclusion};

    fn build(n: u64) -> (MemoryTree, HashMap<(u8, u64), Hash>) {
        let mut t = MemoryTree::new();
        let mut store = HashMap::new();
        for i in 0..n {
            let data = format!("leaf {i}");
            t.append(data.as_bytes());
            for (l, idx, h) in
                nodes_completed_by(i, leaf_hash(data.as_bytes()), &store).expect("append")
            {
                store.insert((l, idx), h);
            }
        }
        (t, store)
    }

    #[test]
    fn stored_roots_and_proofs_match_memory_tree() {
        let (t, store) = build(70);
        for size in 0..=70u64 {
            assert_eq!(
                root(size, &store),
                t.root_at(size).map_err(|_| unreachable!()),
                "size {size}"
            );
            for i in 0..size {
                let p = inclusion_proof(i, size, &store).expect("proof");
                assert_eq!(p, t.inclusion_proof(i, size).expect("mem proof"));
                assert!(verify_inclusion(
                    i,
                    size,
                    &t.leaf(i).expect("leaf"),
                    &p,
                    &t.root_at(size).expect("root")
                ));
            }
            for first in 0..=size {
                let p = consistency_proof(first, size, &store).expect("proof");
                assert_eq!(p, t.consistency_proof(first, size).expect("mem proof"));
                let (a, b) = (t.root_at(first).expect("r"), t.root_at(size).expect("r"));
                assert!(verify_consistency(first, size, &a, &b, &p));
            }
        }
    }

    #[test]
    fn proofs_need_only_logarithmic_nodes() {
        let needed = nodes_needed(|src| {
            let _ = inclusion_proof(123_456, 1_000_000, src);
        });
        assert!(needed.len() <= 40, "needed {}", needed.len());
    }

    #[test]
    fn missing_node_is_reported() {
        let store: HashMap<(u8, u64), Hash> = HashMap::new();
        assert_eq!(root(1, &store), Err(MissingNode { level: 0, index: 0 }));
    }
}
