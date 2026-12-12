//! The chunk locator: which pack, offset and length hold a blob, without loading the repository's index (every index
//! file: about 420 MB at 10 million chunks, too much for a browser, and for the CLI at 10 TB). A cache beside the
//! repository, `sbx/loc/<object>/<shard>`, sealed with a key derived from the master key (rustic_core's
//! `seal_extension`), so restic tools ignore it and losing or damaging any of it costs only speed.
//!
//! This step writes **deltas**: one object per index file, holding that file's blob locations, written by the push
//! (or tree edit) that adds the index file, before HEAD names it. Shards are named by a keyed hash of the blob id
//! (`extension_mac`), never by the id: a blob id is the SHA-256 of its plaintext, and a one-chunk file's is its whole
//! content's hash. Deltas use a fixed 2-hex-digit shard name (256 shards at most per index file).
//!
//! A reader accepts a shard only if it opens under the locator's key, names the object and shard it was fetched as,
//! and every entry is in bounds and hashes into that shard (`parse`).

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

/// The key derivation context of locator objects.
pub const CONTEXT: &str = "locator";
/// Hex digits of a delta's shard names.
pub const DELTA_P: usize = 2;
/// Entries one shard may hold (a reader refuses more before using any).
pub const MAX_ENTRIES: usize = 1 << 16;
/// A shard's largest decompressed size, in bytes (bounded before allocating).
pub const MAX_SHARD_BYTES: usize = 32 << 20;
/// A data blob's largest uncompressed size: restic's chunker maximum (8 MiB).
pub const MAX_DATA: u32 = 8 << 20;
/// A tree blob's largest uncompressed size accepted from a locator.
pub const MAX_TREE: u32 = 64 << 20;
/// Encryption overhead of a stored blob (IV and MAC), and a pack's largest size (rustic's packer maximum).
pub const SEAL_OVERHEAD: u32 = 32;
pub const MAX_PACK: u64 = 4076 << 20;

/// One shard's plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shard {
    pub v: u32,
    /// The object it belongs to (a delta: its index file's id) and its own name: a shard served under another
    /// object or name is refused (no swapping or replaying shards with valid MACs).
    pub obj: String,
    pub shard: String,
    pub packs: Vec<String>,
    /// [blob id, pack index, offset, length, uncompressed length (0: stored uncompressed), 1 for a tree blob]
    pub blobs: Vec<(String, u32, u32, u32, u32, u8)>,
}

/// A blob's location, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loc {
    pub pack: String,
    pub offset: u32,
    pub length: u32,
    pub ulen: u32,
    pub tree: bool,
}

/// A blob's shard name: the first `p` hex digits of the keyed hash of its id (`mac` is the repository's
/// `extension_mac(CONTEXT, ..)`).
pub fn shard_name(mac: &dyn Fn(&[u8]) -> [u8; 32], blob_id_hex: &str, p: usize) -> Result<String> {
    let id = hex::decode(blob_id_hex).map_err(|_| anyhow!("a blob id that isn't hex"))?;
    Ok(hex::encode(mac(&id))[..p].to_string())
}

/// Index files a HEAD may name beyond its set's coverage before a compaction merges them into a new set.
pub const COMPACT_AT: usize = 16;
/// A compaction that has run longer than this (half the retention grace period for unreferenced locator objects)
/// gives up without moving HEAD: retention might have collected the set it wrote.
pub const MAX_COMPACT_SECS: u64 = 12 * 3600;

/// A set's shard-name length for `n` blobs: about 256 entries per shard (2, 3 or 4 hex digits).
pub fn set_p(n: usize) -> usize {
    if n <= 256 * 256 {
        2
    } else if n <= 256 * 4096 {
        3
    } else {
        4
    }
}

/// The delta shards of index file `obj`, given its blobs as (blob id, pack id, offset, length, ulen, tree).
pub fn build(mac: &dyn Fn(&[u8]) -> [u8; 32], obj: &str, blobs: impl IntoIterator<Item = (String, String, u32, u32, u32, bool)>) -> Result<Vec<Shard>> {
    build_p(mac, obj, DELTA_P, blobs)
}

/// The shards of object `obj` with `p`-digit names.
pub fn build_p(mac: &dyn Fn(&[u8]) -> [u8; 32], obj: &str, p: usize, blobs: impl IntoIterator<Item = (String, String, u32, u32, u32, bool)>) -> Result<Vec<Shard>> {
    let mut by: BTreeMap<String, (Vec<String>, Vec<(String, u32, u32, u32, u32, u8)>)> = BTreeMap::new();
    for (id, pack, offset, length, ulen, tree) in blobs {
        let name = shard_name(mac, &id, p)?;
        let (packs, rows) = by.entry(name).or_default();
        let pi = match packs.iter().position(|p| *p == pack) {
            Some(i) => i,
            None => {
                packs.push(pack);
                packs.len() - 1
            }
        };
        rows.push((id, u32::try_from(pi)?, offset, length, ulen, u8::from(tree)));
    }
    Ok(by.into_iter().map(|(shard, (packs, blobs))| Shard { v: 1, obj: obj.to_string(), shard, packs, blobs }).collect())
}

/// Parse and check a shard's plaintext, as fetched for object `obj` under name `shard`: the format; the object and
/// name it carries; at most MAX_ENTRIES entries; every pack index in range; every length within the bounds of a data
/// or tree blob; offset + length within a pack; every blob id hashing into this shard. Any failure refuses the whole
/// shard (the reader then uses the index file: a bad locator costs speed, never a read).
pub fn parse(mac: &dyn Fn(&[u8]) -> [u8; 32], obj: &str, shard: &str, plain: &[u8]) -> Result<Shard> {
    let s: Shard = serde_json::from_slice(plain).map_err(|e| anyhow!("a locator shard that isn't one ({e})"))?;
    if s.v != 1 {
        bail!("a locator shard of version {}", s.v);
    }
    if s.obj != obj || s.shard != shard {
        bail!("a locator shard for {}/{} served as {obj}/{shard}", s.obj, s.shard);
    }
    if s.blobs.len() > MAX_ENTRIES || s.packs.len() > MAX_ENTRIES {
        bail!("a locator shard with too many entries");
    }
    for p in &s.packs {
        if p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("a locator shard with a malformed pack id");
        }
    }
    for (id, pi, offset, length, ulen, tree) in &s.blobs {
        if id.len() != 64 || *pi as usize >= s.packs.len() || *tree > 1 {
            bail!("a locator shard with a malformed entry");
        }
        let cap = if *tree == 1 { MAX_TREE } else { MAX_DATA };
        let stored_cap = cap.saturating_add(SEAL_OVERHEAD);
        if *length <= SEAL_OVERHEAD || *length > stored_cap || *ulen > cap || u64::from(*offset) + u64::from(*length) > MAX_PACK {
            bail!("a locator shard with an entry out of bounds");
        }
        if shard_name(mac, id, shard.len())? != shard {
            bail!("a locator shard with an entry of another shard");
        }
    }
    Ok(s)
}

/// The location of `blob` in a parsed shard, if it is there.
pub fn find(s: &Shard, blob: &str) -> Option<Loc> {
    s.blobs.iter().find(|b| b.0 == blob).map(|b| Loc { pack: s.packs[b.1 as usize].clone(), offset: b.2, length: b.3, ulen: b.4, tree: b.5 == 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // (a stand-in keyed hash: what matters here is that names come from it, not from the id)
    fn mac(d: &[u8]) -> [u8; 32] {
        Sha256::new().chain_update(b"test key").chain_update(d).finalize().into()
    }
    fn id(n: u8) -> String {
        hex::encode([n; 32])
    }
    fn pack(n: u8) -> String {
        hex::encode([0xa0 ^ n; 32])
    }
    fn shards(n: u8) -> Vec<Shard> {
        build(&mac, "obj1", (0..n).map(|i| (id(i), pack(i % 3), u32::from(i) * 100, 50, 40, i % 5 == 0))).unwrap()
    }

    #[test]
    fn deltas_put_each_blob_in_its_keyed_shard_and_find_it() {
        let all = shards(200);
        assert!(all.iter().all(|s| s.shard.len() == DELTA_P));
        assert_eq!(all.iter().map(|s| s.blobs.len()).sum::<usize>(), 200);
        for i in 0..200u8 {
            let name = shard_name(&mac, &id(i), DELTA_P).unwrap();
            // (named by the keyed hash, not by the id's own prefix)
            let s = all.iter().find(|s| s.shard == name).unwrap();
            let plain = serde_json::to_vec(s).unwrap();
            let parsed = parse(&mac, "obj1", &name, &plain).unwrap();
            let l = find(&parsed, &id(i)).unwrap();
            assert_eq!((l.pack, l.offset, l.length, l.ulen, l.tree), (pack(i % 3), u32::from(i) * 100, 50, 40, i % 5 == 0));
        }
        assert_ne!(shard_name(&mac, &id(7), 2).unwrap(), id(7)[..2].to_string());
    }

    #[test]
    fn a_set_uses_the_prefix_its_size_calls_for() {
        assert_eq!(set_p(300), 2);
        assert_eq!(set_p(65_536), 2);
        assert_eq!(set_p(65_537), 3);
        assert_eq!(set_p(2_000_000), 4);
        let all = build_p(&mac, "set-x", 3, (0..50u8).map(|i| (id(i), pack(0), 0, 50, 40, false))).unwrap();
        assert!(all.iter().all(|s| s.shard.len() == 3 && s.obj == "set-x"));
        for s in &all {
            assert!(parse(&mac, "set-x", &s.shard, &serde_json::to_vec(s).unwrap()).is_ok());
        }
    }

    #[test]
    fn a_shard_served_as_another_object_or_name_is_refused() {
        let s = shards(50).remove(0);
        let plain = serde_json::to_vec(&s).unwrap();
        assert!(parse(&mac, "obj1", &s.shard, &plain).is_ok());
        // (another object: a shard swapped between index files, or an old one replayed)
        assert!(parse(&mac, "obj2", &s.shard, &plain).is_err());
        // (another name)
        let other = if s.shard == "00" { "01" } else { "00" };
        assert!(parse(&mac, "obj1", other, &plain).is_err());
        // (an entry that doesn't hash into the shard it claims, even with the right obj and shard fields)
        let mut forged = s.clone();
        forged.blobs.push((id(250), 0, 0, 50, 40, 0));
        if shard_name(&mac, &id(250), DELTA_P).unwrap() != s.shard {
            assert!(parse(&mac, "obj1", &s.shard, &serde_json::to_vec(&forged).unwrap()).is_err());
        }
    }

    #[test]
    fn every_bound_is_checked_before_use() {
        let s = shards(50).into_iter().find(|s| !s.blobs.is_empty()).unwrap();
        let check = |f: &dyn Fn(&mut Shard)| {
            let mut t = s.clone();
            f(&mut t);
            parse(&mac, "obj1", &t.shard.clone(), &serde_json::to_vec(&t).unwrap()).is_err()
        };
        assert!(check(&|t| t.blobs[0].1 = t.packs.len() as u32)); // a pack index past packs[]
        assert!(check(&|t| t.blobs[0].3 = MAX_DATA + SEAL_OVERHEAD + 1)); // a data blob too long
        assert!(check(&|t| t.blobs[0].4 = MAX_DATA + 1)); // its uncompressed length too long
        assert!(check(&|t| t.blobs[0].3 = SEAL_OVERHEAD)); // shorter than its seal
        assert!(check(&|t| { t.blobs[0].2 = u32::MAX; t.blobs[0].3 = 1000 })); // offset + length past a pack's maximum
        assert!(check(&|t| t.blobs[0].5 = 2)); // a type that isn't data or tree
        assert!(check(&|t| t.blobs[0].0 = "zz".into())); // a malformed id
        assert!(check(&|t| t.packs[0] = "nothex".into())); // a malformed pack id
        assert!(check(&|t| t.v = 2)); // another version
        // (too many entries: refused before any is used)
        assert!(check(&|t| { let b = t.blobs[0].clone(); t.blobs = vec![b; MAX_ENTRIES + 1] }));
        // (a tree blob may be larger than a data blob, within its own cap)
        let mut tree = s.clone();
        tree.blobs[0].5 = 1;
        tree.blobs[0].4 = MAX_DATA + 1;
        tree.blobs[0].3 = MAX_DATA + 1;
        assert!(parse(&mac, "obj1", &tree.shard.clone(), &serde_json::to_vec(&tree).unwrap()).is_ok());
        // (not JSON at all)
        assert!(parse(&mac, "obj1", &s.shard, b"\x00\x01garbage").is_err());
    }
}
