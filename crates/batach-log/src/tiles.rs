//! C2SP tlog-tiles: the static-file form of the log.
//!
//! * `tile/<L>/<N>[.p/<W>]`: hashes of tree nodes at level `8 * L`, indices
//!   `256 * N` to `256 * N + W - 1`, concatenated. Full tiles have W = 256 and
//!   no `.p/` suffix.
//! * `tile/entries/<N>[.p/<W>]`: an entry bundle, each leaf prefixed with its
//!   length as a big-endian u16.
//! * `<N>` is written as zero-padded three-digit path elements; all but the
//!   last start with `x`, so 1234067 is `x001/x234/067`.

pub const TILE_HEIGHT: u8 = 8;
pub const TILE_WIDTH: u64 = 1 << TILE_HEIGHT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TilePath {
    /// Hash tile at tile level `level`.
    Hash { level: u8, index: u64, width: u16 },
    /// Entry bundle.
    Entries { index: u64, width: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TileError {
    #[error("not a valid tile path")]
    BadPath,
    #[error("entry of {0} bytes is too large for a bundle")]
    EntryTooLarge(usize),
    #[error("malformed entry bundle")]
    BadBundle,
}

fn encode_index(n: u64) -> String {
    let mut groups = Vec::new();
    let mut n = n;
    loop {
        groups.push(n % 1000);
        n /= 1000;
        if n == 0 {
            break;
        }
    }
    groups.reverse();
    let last = groups.len() - 1;
    groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            if i == last {
                format!("{g:03}")
            } else {
                format!("x{g:03}")
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn decode_index(parts: &[&str]) -> Option<u64> {
    let (last, init) = parts.split_last()?;
    let mut n: u64 = 0;
    for p in init {
        let d = p.strip_prefix('x')?;
        if d.len() != 3 || !d.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        n = n.checked_mul(1000)?.checked_add(d.parse().ok()?)?;
    }
    if last.len() != 3 || !last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.checked_mul(1000)?.checked_add(last.parse().ok()?)
}

impl TilePath {
    pub fn width(&self) -> u16 {
        match self {
            TilePath::Hash { width, .. } | TilePath::Entries { width, .. } => *width,
        }
    }

    /// Render without the leading `tile/`.
    pub fn render(&self) -> String {
        let (head, index, width) = match self {
            TilePath::Hash {
                level,
                index,
                width,
            } => (level.to_string(), *index, *width),
            TilePath::Entries { index, width } => ("entries".to_string(), *index, *width),
        };
        let mut s = format!("{head}/{}", encode_index(index));
        if u64::from(width) != TILE_WIDTH {
            s.push_str(&format!(".p/{width}"));
        }
        s
    }

    /// Parse the part of a URL after `tile/`.
    pub fn parse(path: &str) -> Result<Self, TileError> {
        let (body, width) = match path.split_once(".p/") {
            Some((b, w)) => {
                let w: u16 = w.parse().map_err(|_| TileError::BadPath)?;
                if w == 0 || u64::from(w) >= TILE_WIDTH {
                    return Err(TileError::BadPath);
                }
                (b, w)
            }
            None => (path, TILE_WIDTH as u16),
        };
        let mut parts: Vec<&str> = body.split('/').collect();
        if parts.len() < 2 {
            return Err(TileError::BadPath);
        }
        let head = parts.remove(0);
        let index = decode_index(&parts).ok_or(TileError::BadPath)?;
        if head == "entries" {
            return Ok(TilePath::Entries { index, width });
        }
        let level: u8 = head.parse().map_err(|_| TileError::BadPath)?;
        if level > 63 || head.len() > 1 && head.starts_with('0') {
            return Err(TileError::BadPath);
        }
        Ok(TilePath::Hash {
            level,
            index,
            width,
        })
    }

    /// Whether this tile exists (in full or as this partial) in a tree of `size`.
    pub fn exists_in(&self, size: u64) -> bool {
        let level = match self {
            TilePath::Hash { level, .. } => *level,
            TilePath::Entries { .. } => 0,
        };
        let shift = u32::from(level) * u32::from(TILE_HEIGHT);
        let nodes = if shift >= 64 { 0 } else { size >> shift };
        let (index, width) = match self {
            TilePath::Hash { index, width, .. } | TilePath::Entries { index, width } => {
                (*index, *width)
            }
        };
        let Some(start) = index.checked_mul(TILE_WIDTH) else {
            return false;
        };
        let available = nodes.saturating_sub(start).min(TILE_WIDTH);
        u64::from(width) <= available && available > 0
    }
}

/// Encode leaves as an entry bundle.
pub fn encode_bundle<'a>(
    entries: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, TileError> {
    let mut out = Vec::new();
    for e in entries {
        let len = u16::try_from(e.len()).map_err(|_| TileError::EntryTooLarge(e.len()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(e);
    }
    Ok(out)
}

/// Split an entry bundle back into leaves.
pub fn decode_bundle(mut data: &[u8]) -> Result<Vec<Vec<u8>>, TileError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 {
            return Err(TileError::BadBundle);
        }
        let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
        data = &data[2..];
        if data.len() < len {
            return Err(TileError::BadBundle);
        }
        out.push(data[..len].to_vec());
        data = &data[len..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_encoding_matches_spec_examples() {
        assert_eq!(encode_index(0), "000");
        assert_eq!(encode_index(256), "256");
        assert_eq!(encode_index(1000), "x001/000");
        assert_eq!(encode_index(1_234_067), "x001/x234/067");
    }

    #[test]
    fn paths_round_trip() {
        for p in [
            TilePath::Hash {
                level: 0,
                index: 1_234_067,
                width: 256,
            },
            TilePath::Hash {
                level: 2,
                index: 0,
                width: 17,
            },
            TilePath::Entries {
                index: 5,
                width: 256,
            },
            TilePath::Entries {
                index: 1000,
                width: 3,
            },
        ] {
            assert_eq!(TilePath::parse(&p.render()), Ok(p), "{}", p.render());
        }
        assert_eq!(
            TilePath::Hash {
                level: 2,
                index: 0,
                width: 17
            }
            .render(),
            "2/000.p/17"
        );
    }

    #[test]
    fn bad_paths_are_rejected() {
        for bad in [
            "0/1",
            "0/x01/000",
            "0/000.p/0",
            "0/000.p/256",
            "entries",
            "64/000",
            "01/000",
        ] {
            assert!(TilePath::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn existence_follows_tree_size() {
        // 300 leaves: one full level-0 tile, then a partial of 44.
        assert!(
            TilePath::Hash {
                level: 0,
                index: 0,
                width: 256
            }
            .exists_in(300)
        );
        assert!(
            TilePath::Hash {
                level: 0,
                index: 1,
                width: 44
            }
            .exists_in(300)
        );
        assert!(
            !TilePath::Hash {
                level: 0,
                index: 1,
                width: 256
            }
            .exists_in(300)
        );
        // Level 1 holds nodes covering 256 leaves: just one at size 300.
        assert!(
            TilePath::Hash {
                level: 1,
                index: 0,
                width: 1
            }
            .exists_in(300)
        );
        assert!(
            !TilePath::Hash {
                level: 1,
                index: 0,
                width: 2
            }
            .exists_in(300)
        );
    }

    #[test]
    fn bundles_round_trip_and_reject_oversized_entries() {
        let entries: Vec<&[u8]> = vec![b"one", b"", b"three"];
        let b = encode_bundle(entries.iter().copied()).expect("encode");
        assert_eq!(
            decode_bundle(&b).expect("decode"),
            vec![b"one".to_vec(), vec![], b"three".to_vec()]
        );
        let big = vec![0u8; 70_000];
        assert_eq!(
            encode_bundle([big.as_slice()]),
            Err(TileError::EntryTooLarge(70_000))
        );
        assert_eq!(decode_bundle(&[0, 5, 1]), Err(TileError::BadBundle));
    }
}
