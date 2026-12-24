//! Canon: an ordered key-value store where equal data always has an equal hash. See SPEC.md.
use sha2::{Digest, Sha256};
use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::{btree_map, BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{BufReader, Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
use std::ops::Bound::{self, Excluded, Included, Unbounded};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

pub type Hash = [u8; 32];
type Bytes = Vec<u8>;
/// A key and its new value; `None` deletes.
pub type Change = (Bytes, Option<Bytes>);

/// Part of a shared buffer. The edits of a commit all point into one, so that keeping and freeing them stays cheap.
#[derive(Clone)]
struct Slice { buf: Arc<Bytes>, at: u32, len: u32 }
impl Slice { fn whole(b: Bytes) -> Slice { Slice { at: 0, len: b.len() as u32, buf: Arc::new(b) } } }
impl std::ops::Deref for Slice { type Target = [u8]; fn deref(&self) -> &[u8] { &self.buf[self.at as usize..][..self.len as usize] } }

/// A key with its first 8 bytes at hand, so that most comparisons need not follow the pointer.
#[derive(Clone)]
struct Key { pre: u64, all: Slice }
impl Key {
    fn new(all: Slice) -> Key { Key { pre: prefix(&all), all } }
    fn own(b: &[u8]) -> Key { Key::new(Slice::whole(b.to_vec())) }
}
impl std::ops::Deref for Key { type Target = [u8]; fn deref(&self) -> &[u8] { &self.all } }
/// What a key is looked up by: itself, or `(prefix(bytes), bytes)`.
trait Probe { fn parts(&self) -> (u64, &[u8]); }
impl Probe for Key { fn parts(&self) -> (u64, &[u8]) { (self.pre, self) } }
impl Probe for (u64, &[u8]) { fn parts(&self) -> (u64, &[u8]) { *self } }
impl<'a> Borrow<dyn Probe + 'a> for Key { fn borrow(&self) -> &(dyn Probe + 'a) { self } }
impl Ord for dyn Probe + '_ {
    fn cmp(&self, o: &Self) -> Ordering { let (a, b) = (self.parts(), o.parts()); a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)) }
}
impl PartialOrd for dyn Probe + '_ { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
impl PartialEq for dyn Probe + '_ { fn eq(&self, o: &Self) -> bool { self.parts() == o.parts() } }
impl Eq for dyn Probe + '_ {}
impl Ord for Key { fn cmp(&self, o: &Key) -> Ordering { self.pre.cmp(&o.pre).then_with(|| self.all.cmp(&o.all)) } }
impl PartialOrd for Key { fn partial_cmp(&self, o: &Key) -> Option<Ordering> { Some(self.cmp(o)) } }
impl PartialEq for Key { fn eq(&self, o: &Key) -> bool { self.pre == o.pre && self.all[..] == o.all[..] } }
impl Eq for Key {}
type Edit = (Key, Option<Slice>);
type Edits = BTreeMap<Key, Option<Slice>>;

/// The edits from a key on, in order.
fn edits_from<'a>(edits: &'a Edits, k: Bound<&[u8]>) -> btree_map::Range<'a, Key, Option<Slice>> {
    let probe = match k { Included(k) | Excluded(k) => (prefix(k), k), Unbounded => return edits.range::<Key, _>(..) };
    let probe = &probe as &dyn Probe;
    edits.range::<dyn Probe, _>((if matches!(k, Included(_)) { Included(probe) } else { Excluded(probe) }, Unbounded))
}

const MAGIC: &[u8] = b"CANON03\n";
const MAGIC_02: &[u8] = b"CANON02\n"; // the same format without 'F' frames
const MAX_KEY: usize = 4096;
const MAX_VALUE: usize = 1 << 20;
const LOG_MAX: usize = 16 << 20; // bigger batches go straight into the tree
const FOLD_AT: usize = 64 << 20;
const FLUSH: usize = 8 << 20; // most new nodes to hold before writing them out
const CACHE: usize = 256 << 20;
const READER_CACHE: usize = 64 << 20;
const MERGE: usize = 8; // most edits to make visible at a time: readers wait meanwhile
const CHECKPOINT_AT: u64 = 1 << 20;
const IDX: &[u8] = b"CANONIX2";
const PREALLOC: u64 = 1 << 20; // zero-filled space ahead of the log, so a sync need not grow the file

/// Node ids are SHA-256 output, so their first 8 bytes already are a good table hash.
#[derive(Default)]
struct IdHasher(u64);
impl Hasher for IdHasher {
    fn write(&mut self, b: &[u8]) { if let Some(x) = b.get(..8) { self.0 = u64::from_le_bytes(x.try_into().unwrap()) } }
    fn finish(&self) -> u64 { self.0 }
}
type Ids<V> = HashMap<Hash, V, BuildHasherDefault<IdHasher>>;
fn prefix(k: &[u8]) -> u64 {
    let mut p = [0; 8];
    p[..k.len().min(8)].copy_from_slice(&k[..k.len().min(8)]);
    u64::from_be_bytes(p)
}

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
fn bad(msg: &str) -> Error { Error::new(ErrorKind::InvalidData, msg.to_string()) }
// Always at a given position: several threads use the file, so its cursor means nothing.
#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], pos: u64) -> Result<()> { std::os::unix::fs::FileExt::read_exact_at(f, buf, pos) }
#[cfg(unix)]
fn write_at(f: &File, buf: &[u8], pos: u64) -> Result<()> { std::os::unix::fs::FileExt::write_all_at(f, buf, pos) }
#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut pos: u64) -> Result<()> {
    while !buf.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_read(f, buf, pos)?;
        if n == 0 { return Err(ErrorKind::UnexpectedEof.into()) }
        (buf, pos) = (&mut buf[n..], pos + n as u64);
    }
    Ok(())
}
#[cfg(windows)]
fn write_at(f: &File, mut buf: &[u8], mut pos: u64) -> Result<()> {
    while !buf.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_write(f, buf, pos)?;
        if n == 0 { return Err(ErrorKind::WriteZero.into()) }
        (buf, pos) = (&buf[n..], pos + n as u64);
    }
    Ok(())
}
fn hash_of(b: &[u8]) -> Result<Hash> { b.try_into().map_err(|_| bad("bad hash")) }
fn take<'a>(b: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8]> {
    let s = b.get(*p..*p + n).ok_or_else(|| bad("truncated"))?;
    *p += n;
    Ok(s)
}
fn be(b: &[u8]) -> usize { b.iter().fold(0, |n, &x| n << 8 | x as usize) }

/// A parsed node: the canonical bytes, plus what makes searching them fast.
struct Node {
    raw: Bytes,
    level: u8,
    skip: usize,                    // length of the prefix all keys share
    pre: Vec<u64>,                  // the 8 key bytes after it, zero-padded
    at: Vec<u32>,                   // where each entry starts in `raw`
    kids: Vec<OnceLock<Weak<Node>>>, // shortcuts to children that are in the cache
    used: AtomicBool,               // searched since the last eviction
}

impl Node {
    fn parse(raw: Bytes) -> Result<Node> {
        let mut p = 0;
        let level = take(&raw, &mut p, 1)?[0];
        let count = be(take(&raw, &mut p, 4)?);
        let mut at = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            at.push(p as u32);
            let k = be(take(&raw, &mut p, 2)?);
            take(&raw, &mut p, k)?;
            let v = be(take(&raw, &mut p, 4)?);
            take(&raw, &mut p, v)?;
        }
        if p != raw.len() { return Err(bad("malformed node")) }
        let mut n = Node { raw, level, skip: 0, pre: vec![], at, kids: vec![], used: AtomicBool::new(false) };
        if count > 0 { n.skip = n.key(0).iter().zip(n.key(count - 1)).take_while(|(a, b)| a == b).count() }
        n.pre = (0..count).map(|i| prefix(n.key(i).get(n.skip..).unwrap_or(&[]))).collect();
        if level > 0 { n.kids.resize_with(count, OnceLock::new) }
        Ok(n)
    }
    fn len(&self) -> usize { self.at.len() }
    fn size(&self) -> usize { self.raw.len() + 20 * self.len() + 200 }
    fn key(&self, i: usize) -> &[u8] {
        let p = self.at[i] as usize;
        &self.raw[p + 2..p + 2 + be(&self.raw[p..p + 2])]
    }
    fn val(&self, i: usize) -> &[u8] {
        let p = self.at[i] as usize + 2 + self.key(i).len();
        &self.raw[p + 4..p + 4 + be(&self.raw[p..p + 4])]
    }
    /// Index of the first key >= `key` (or > `key` when `after`).
    fn seek(&self, key: &[u8], after: bool) -> usize {
        self.used.store(true, Relaxed);
        if self.skip > 0 {
            match key[..key.len().min(self.skip)].cmp(&self.key(0)[..self.skip]) {
                Ordering::Less => return 0,
                Ordering::Greater => return self.len(),
                Ordering::Equal => {}
            }
        }
        let want = prefix(&key[self.skip..]);
        let mut i = self.pre.partition_point(|p| *p < want);
        let same = self.pre[i..].partition_point(|p| *p == want);
        i += self.at[i..i + same].partition_point(|&p| {
            let k = &self.raw[p as usize + 2..][..be(&self.raw[p as usize..][..2])];
            k < key || after && k == key
        });
        i
    }
}

/// The value of `key` in the bytes of a leaf, without parsing the rest of it.
fn find<'a>(leaf: &'a [u8], key: &[u8]) -> Result<Option<&'a [u8]>> {
    let mut p = 5;
    while p < leaf.len() {
        let k = be(take(leaf, &mut p, 2)?);
        let k = take(leaf, &mut p, k)?;
        let v = be(take(leaf, &mut p, 4)?);
        let v = take(leaf, &mut p, v)?;
        if k >= key { return Ok((k == key).then_some(v)) }
    }
    Ok(None)
}

fn encode(level: u8, entries: &[(Bytes, Bytes)]) -> Bytes {
    let mut out = vec![level];
    out.extend((entries.len() as u32).to_be_bytes());
    for (k, v) in entries {
        out.extend((k.len() as u16).to_be_bytes());
        out.extend_from_slice(k);
        out.extend((v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    }
    out
}
fn size_in_mem(e: &Edit) -> usize { e.0.len() + e.1.as_ref().map_or(0, |v| v.len()) + 64 }

/// The edits in the payload of a 'W' frame.
fn edits_in(buf: &Arc<Bytes>, out: &mut Vec<Edit>) -> Result<()> {
    let mut p = 0;
    let part = |at: usize, len: usize| Slice { buf: buf.clone(), at: at as u32, len: len as u32 };
    while p < buf.len() {
        let k = be(take(buf, &mut p, 2)?);
        let key = Key::new(part(p, take(buf, &mut p, k)?.len()));
        let v = be(take(buf, &mut p, 4)?);
        out.push((key, if v == u32::MAX as usize { None } else { Some(part(p, take(buf, &mut p, v)?.len())) }));
    }
    Ok(())
}
fn put_edit(out: &mut Bytes, k: &[u8], v: Option<&[u8]>) {
    out.extend((k.len() as u16).to_be_bytes());
    out.extend_from_slice(k);
    out.extend(v.map_or(u32::MAX, |v| v.len() as u32).to_be_bytes());
    out.extend_from_slice(v.unwrap_or(&[]));
}
fn empty() -> Hash { sha(&[&[0; 5]]) }

/// The one rule that fixes the tree's shape.
fn closes(level: u8, count: usize, key: &[u8]) -> bool {
    count >= 256 || ((level == 0 || count >= 2) && sha(&[&[level], key])[0] < 8)
}

/// Root hash of a whole level of entries, building upward until one node remains.
fn build(mut entries: Vec<(Bytes, Bytes)>, mut level: u8, put: &mut dyn FnMut(Bytes) -> Result<Hash>) -> Result<Hash> {
    while !entries.is_empty() {
        let (mut up, mut start) = (Vec::new(), 0);
        for i in 0..entries.len() {
            if closes(level, i + 1 - start, &entries[i].0) || i + 1 == entries.len() {
                let h = put(encode(level, &entries[start..=i]))?;
                up.push((entries[i].0.clone(), h.to_vec()));
                start = i + 1;
            }
        }
        if up.len() == 1 { return hash_of(&up[0].1) }
        entries = up;
        level += 1;
    }
    Ok(empty())
}

/// Check a proof against a trusted root: the value, or `None` if the key is absent.
pub fn verify(root: Hash, key: &[u8], proof: &[Bytes]) -> Result<Option<Bytes>> {
    let mut want = root;
    for (at, raw) in proof.iter().enumerate() {
        if sha(&[raw]) != want { return Err(bad("bad proof")) }
        let n = Node::parse(raw.clone())?;
        let i = n.seek(key, false);
        if n.level == 0 || i == n.len() {
            if at + 1 < proof.len() { return Err(bad("proof goes on after its end")) }
            return Ok((i < n.len() && n.key(i) == key).then(|| n.val(i).to_vec()))
        }
        want = hash_of(n.val(i))?;
    }
    Err(bad("incomplete proof"))
}

/// Where a node is in the file, and whether its hash has been checked since opening.
struct At { pos: u64, len: u32, seen: AtomicBool }

/// Every node in the file. Split in 256 so that growing never moves it all at once, and threads rarely meet.
struct Index(Vec<RwLock<Ids<At>>>);
impl Index {
    fn new() -> Index { Index((0..256).map(|_| RwLock::default()).collect()) }
    fn get(&self, h: &Hash) -> Option<(u64, u32, bool)> {
        self.0[h[31] as usize].read().unwrap().get(h).map(|at| (at.pos, at.len, at.seen.load(Relaxed)))
    }
    fn saw(&self, h: &Hash) { if let Some(at) = self.0[h[31] as usize].read().unwrap().get(h) { at.seen.store(true, Relaxed) } }
    fn insert(&self, h: Hash, pos: u64, len: u32, seen: bool) {
        self.0[h[31] as usize].write().unwrap().insert(h, At { pos, len, seen: AtomicBool::new(seen) });
    }
}

/// The file and what is where in it. Compaction makes a new one; whoever is still reading the old one can finish.
struct Store { f: File, index: Index, replaced: AtomicBool }
impl Drop for Store {
    fn drop(&mut self) {
        // the last one to close a big replaced file waits while its space is given back: let that be a thread of its own
        if let (true, Ok(f)) = (self.replaced.load(Relaxed), self.f.try_clone()) {
            std::thread::spawn(move || { std::thread::sleep(std::time::Duration::from_millis(20)); drop(f) });
        }
    }
}

/// The contents as every thread sees them: always one whole commit that is safely on disk. The newest edits come first.
struct View {
    newest: Option<Arc<Edits>>, // a large commit, while it is merged into `mem`
    mem: Edits,                 // logged, not yet in the tree
    aside: Option<Arc<Edits>>,  // being folded into the next tree
    tree: Hash,
    store: Arc<Store>,
}
type Entry = (Hash, u64, u32);

/// A point in the log: the position after a commit, and that commit's digest.
type Spot = (u64, Hash);

/// Edits on their way into the tree, one small step at a time. Until it is done the old tree stays in use.
struct Fold {
    base: Spot,                 // the last commit whose edits it includes
    level: u8,                  // the level being rewritten
    todo: Arc<Edits>,           // the changes to it
    up: Edits,                  // the changes this makes to the level above
    cur: Bytes,                 // the node being filled
    held: usize,                // how many entries it has
    last: usize,                // where the last of them starts
    at: Option<Bytes>,          // everything up to this key is done
    go: Go,
    count: usize,               // changes done at this level
    delta: i64,                 // growth of the live data
    done: Option<Hash>,         // the new root
}
#[derive(PartialEq, Clone, Copy)]
enum Go { ToNextChange, OnToNextNode, InsideNode }

impl Fold {
    /// From 0 to 1. Each level is taken to be an eighth of the work of the one below: it is less, so the pace never picks up.
    fn progress(&self) -> f64 {
        if self.done.is_some() { return 1.0 }
        1.0 - 0.125f64.powi(self.level as i32) * (1.0 - 0.875 * self.count as f64 / self.todo.len().max(1) as f64)
    }
}

/// A smaller copy of the file being made, one small step at a time.
struct Trim {
    f: File,
    keep: Vec<Hash>,                // snapshots still to copy, before the current tree
    now: Option<Hash>,              // the one being copied
    last: Hash,                     // the one copied last
    stack: Vec<(Hash, Node, usize)>,
    index: Index,
    fresh: Vec<Entry>,
    ids: Bytes,
    buf: Bytes,                     // not yet written
    dirty: usize,                   // not yet synced
    end: Spot,
    mark: Spot,                     // after the last snapshot: only edits follow
    at: Option<Bytes>,              // logged edits are copied up to this key
    edits: Option<usize>,           // how many, once the snapshots are done
    began: u64,
    total: u64,
}

impl Trim {
    fn frame(&mut self, kind: u8, h: Hash, body: &[u8]) {
        self.buf.push(kind);
        self.buf.extend((body.len() as u32).to_be_bytes());
        self.buf.extend_from_slice(body);
        self.ids.push(kind);
        self.ids.extend(h);
        self.end.0 += 5 + body.len() as u64;
    }
    fn commit(&mut self, root: Hash) {
        let digest = sha(&[&self.ids, &root, &self.end.1]);
        for part in [b"C\0\0\0\x60", &root[..], &self.end.1, &digest] { self.buf.extend_from_slice(part) }
        self.end = (self.end.0 + 101, digest);
        self.ids.clear();
    }
    fn log(&mut self, edits: &[u8]) {
        self.frame(b'W', sha(&[edits]), edits);
        self.commit(self.last);
    }
    fn write(&mut self, all: bool) -> Result<()> {
        if !all && self.buf.len() < 1 << 18 { return Ok(()) }
        self.f.write_all(&self.buf)?;
        self.dirty += self.buf.len();
        self.buf.clear();
        if all || self.dirty >= 2 << 20 { self.f.sync_all()?; self.dirty = 0 } // little by little, so the last one is short
        Ok(())
    }
    fn progress(&self, edits: usize) -> f64 {
        match self.edits {
            None => 0.75 * (self.end.0 as f64 / self.total as f64).min(1.0),
            Some(n) => 0.75 + 0.25 * n as f64 / (edits + 1) as f64,
        }
    }
}

/// Reads the database while its owner writes to it, from any thread: one reader each, as many as needed.
/// A commit is seen as soon as it is durable, whole or not at all, and waiting for the disk never holds up a reader.
pub struct Reader {
    view: Arc<RwLock<View>>,
    store: RefCell<Arc<Store>>,
    cache: RefCell<Ids<Arc<Node>>>,
    cached: Cell<usize>,
    buf: RefCell<Bytes>,
    turn: Cell<u8>,
    missed: Cell<usize>, // leaves read without a place in the cache
    /// Memory (bytes) for nodes kept ready to read.
    pub cache_bytes: Cell<usize>,
}

impl Clone for Reader { fn clone(&self) -> Reader { Reader::new(self.view.clone(), self.cache_bytes.get()) } }

impl Reader {
    fn new(view: Arc<RwLock<View>>, cache_bytes: usize) -> Reader {
        let store = view.read().unwrap().store.clone();
        Reader {
            view, store: RefCell::new(store), cache: RefCell::default(), cached: Cell::new(0), buf: RefCell::default(),
            turn: Cell::new(0), missed: Cell::new(0), cache_bytes: Cell::new(cache_bytes),
        }
    }

    /// Look at the current state, and move on to its file if that was replaced.
    fn now<T>(&self, find: impl FnOnce(&View) -> T) -> T {
        let view = look(&self.view);
        let store = (!Arc::ptr_eq(&view.store, &self.store.borrow())).then(|| view.store.clone());
        let seen = find(&view);
        drop(view);
        if let Some(store) = store {
            self.evict(|h, _| store.index.get(h).is_some());
            self.store.replace(store);
        }
        seen
    }

    /// The newest finished snapshot, at once. It is the exact state after some recent commit; later ones are still being folded in.
    /// Even if a cleanup drops it, this reader can go on using it until it next calls `get`, `range` or `snapshot`.
    pub fn snapshot(&self) -> Hash { self.now(|v| v.tree) }

    pub fn get(&self, key: &[u8]) -> Result<Option<Bytes>> {
        let probe = &(prefix(key), key) as &dyn Probe;
        let seen = self.now(|v| {
            let logged = v.newest.as_ref().and_then(|e| e.get(probe)).or_else(|| v.mem.get(probe)).or_else(|| v.aside.as_ref()?.get(probe));
            logged.map(|v| v.as_ref().map(|v| v.to_vec())).ok_or(v.tree)
        });
        match seen { Ok(value) => Ok(value), Err(tree) => self.get_at(tree, key) }
    }

    /// Visit `lo <= key < hi` in order, as of one commit, however long it takes. For a large part of the data prefer
    /// `scan` with a `snapshot`: this first copies the logged edits in the range, and a commit may have to wait for that.
    pub fn range(&self, lo: &[u8], hi: Option<&[u8]>, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<()> {
        let part = |e: &Edits| -> Vec<Edit> {
            edits_from(e, Included(lo)).take_while(|(k, _)| hi.map_or(true, |hi| k[..] < *hi)).map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let (tree, aside, mem, newest) = self.now(|v| (v.tree, v.aside.clone(), part(&v.mem), v.newest.clone()));
        let mut edits: Edits = aside.map_or(vec![], |e| part(&e)).into_iter().chain(mem).chain(newest.map_or(vec![], |e| part(&e))).collect();
        self.scan(tree, lo, hi, &mut |k, v| {
            while let Some(e) = edits.first_entry().filter(|e| e.key()[..] <= *k) {
                let (key, new) = e.remove_entry();
                if let Some(new) = &new { f(&key, new) }
                if key[..] == *k { return }
            }
            f(k, v)
        })?;
        for (k, v) in edits { if let Some(v) = v { f(&k, &v) } }
        Ok(())
    }

    pub fn get_at(&self, root: Hash, key: &[u8]) -> Result<Option<Bytes>> {
        let mut n = self.node(&root)?;
        while n.level > 0 {
            let i = n.seek(key, false);
            if i == n.len() { return Ok(None) }
            let kid = match n.kids[i].get().and_then(|kid| kid.upgrade()) {
                Some(kid) => kid,
                None => {
                    let h = hash_of(n.val(i))?;
                    if n.level == 1 && !self.cache.borrow().contains_key(&h) {
                        let len = self.store.borrow().index.get(&h).map_or(0, |at| at.1 as usize);
                        if self.missed.get() > 4 * self.cache.borrow().len().max(250) {
                            // many went without while these had a place: free those that nobody used meanwhile
                            self.missed.set(0);
                            self.evict(|_, n| n.used.swap(false, Relaxed));
                        }
                        if !self.has_room(5 * len + 200) {
                            self.missed.set(self.missed.get() + 1);
                            let mut buf = self.buf.borrow_mut(); // take the one value and leave the cache alone
                            self.load(&h, &mut buf, false)?;
                            return Ok(find(&buf, key)?.map(|v| v.to_vec()));
                        }
                    }
                    let kid = self.node(&h)?;
                    let _ = n.kids[i].set(Arc::downgrade(&kid));
                    kid
                }
            };
            n = kid;
        }
        let i = n.seek(key, false);
        Ok((i < n.len() && n.key(i) == key).then(|| n.val(i).to_vec()))
    }

    /// Visit `lo <= key < hi` in order in a snapshot.
    pub fn scan(&self, root: Hash, lo: &[u8], hi: Option<&[u8]>, f: &mut dyn FnMut(&[u8], &[u8])) -> Result<()> {
        let n = self.node(&root)?;
        for i in n.seek(lo, false)..n.len() {
            let past = hi.is_some_and(|hi| n.key(i) >= hi);
            if n.level > 0 { self.scan(hash_of(n.val(i))?, lo, hi, f)? } else if !past { f(n.key(i), n.val(i)) }
            if past { break }
        }
        Ok(())
    }

    /// Differences between two snapshots, skipping every shared subtree.
    pub fn diff(&self, a: Hash, b: Hash) -> Result<Vec<(Bytes, Option<Bytes>, Option<Bytes>)>> {
        let mut sides = [BTreeSet::from([a]), BTreeSet::from([b])];
        loop {
            let common: Vec<Hash> = sides[0].intersection(&sides[1]).copied().collect();
            sides.iter_mut().for_each(|s| s.retain(|h| !common.contains(h)));
            let mut top = 0;
            for h in sides.iter().flatten() { top = top.max(self.node(h)?.level) }
            if top == 0 { break }
            for s in &mut sides {
                let mut next = BTreeSet::new();
                for h in s.iter() {
                    let n = self.node(h)?;
                    if n.level < top { next.insert(*h); continue }
                    for i in 0..n.len() { next.insert(hash_of(n.val(i))?); }
                }
                *s = next;
            }
        }
        let mut maps = [BTreeMap::new(), BTreeMap::new()];
        for (s, m) in sides.iter().zip(&mut maps) {
            for h in s {
                let n = self.node(h)?;
                for i in 0..n.len() { m.insert(n.key(i).to_vec(), n.val(i).to_vec()); }
            }
        }
        let keys: BTreeSet<&Bytes> = maps[0].keys().chain(maps[1].keys()).collect();
        Ok(keys.into_iter().filter(|k| maps[0].get(*k) != maps[1].get(*k))
            .map(|k| (k.clone(), maps[0].get(k).cloned(), maps[1].get(k).cloned())).collect())
    }

    pub fn raw(&self, h: &Hash) -> Result<Bytes> { Ok(self.node(h)?.raw.clone()) }

    pub fn prove(&self, root: Hash, key: &[u8]) -> Result<Vec<Bytes>> {
        let (mut h, mut proof) = (root, vec![]);
        loop {
            let n = self.node(&h)?;
            proof.push(n.raw.clone());
            let i = n.seek(key, false);
            if n.level == 0 || i == n.len() { return Ok(proof) }
            h = hash_of(n.val(i))?;
        }
    }

    /// True if a snapshot has the canonical shape.
    pub fn check(&self, root: Hash) -> Result<bool> {
        let mut all = vec![];
        self.scan(root, &[], None, &mut |k, v| all.push((k.to_vec(), v.to_vec())))?;
        Ok(build(all, 0, &mut |raw| Ok(sha(&[&raw])))? == root)
    }

    /// Read a node's bytes, checking its hash the first time, or `again`.
    fn load(&self, h: &Hash, raw: &mut Bytes, again: bool) -> Result<()> {
        let mut at = self.store.borrow().index.get(h);
        if at.is_none() && *h != empty() {
            self.now(|_| ()); // perhaps it is in a newer file
            at = self.store.borrow().index.get(h);
        }
        let Some((pos, len, seen)) = at else {
            if *h != empty() { return Err(bad("missing node")) }
            *raw = vec![0; 5];
            return Ok(());
        };
        raw.resize(len as usize, 0);
        let store = self.store.borrow();
        read_at(&store.f, raw, pos)?;
        if seen && !again { return Ok(()) }
        if sha(&[raw]) != *h { return Err(bad("corrupt node")) }
        store.index.saw(h);
        Ok(())
    }

    fn node(&self, h: &Hash) -> Result<Arc<Node>> {
        if let Some(n) = self.at_hand(h) { return Ok(n) }
        let mut raw = vec![];
        self.load(h, &mut raw, false)?;
        let node = Arc::new(Node::parse(raw)?);
        self.keep(*h, node.clone());
        Ok(node)
    }
    fn at_hand(&self, h: &Hash) -> Option<Arc<Node>> { self.cache.borrow().get(h).cloned() }

    fn keep(&self, h: Hash, n: Arc<Node>) {
        if self.cached.get() + n.size() > self.cache_bytes.get() {
            // drop a quarter, sparing upper levels in use
            let turn = self.turn.replace(self.turn.get().wrapping_add(1));
            self.evict(|h, n| n.used.swap(false, Relaxed) && n.level > 0 || h[8].wrapping_add(turn) % 4 != 0)
        }
        self.cached.set(self.cached.get() + n.size());
        self.cache.borrow_mut().insert(h, n);
    }

    /// Room for a leaf nobody has to keep: the last eighth is left for the upper levels, which every lookup needs.
    fn has_room(&self, size: usize) -> bool { self.cached.get() + size <= self.cache_bytes.get() / 8 * 7 }

    fn evict(&self, stay: impl Fn(&Hash, &Node) -> bool) {
        let (mut left, mut cache) = (0, self.cache.borrow_mut());
        cache.retain(|h, n| {
            let stay = stay(h, n);
            if stay { left += n.size() }
            stay
        });
        if left > self.cache_bytes.get() / 8 * 7 { cache.clear(); left = 0 } // the upper levels alone do not fit
        self.cached.set(left);
    }
}

/// These locks are held for a few microseconds, less than it takes to be put to sleep and woken: so try for a while first.
fn soon<T>(mut attempt: impl FnMut() -> Option<T>) -> Option<T> {
    for _ in 0..200 {
        if let Some(got) = attempt() { return Some(got) }
        for _ in 0..8 { std::hint::spin_loop() }
    }
    None
}
fn look(view: &RwLock<View>) -> RwLockReadGuard<'_, View> { soon(|| view.try_read().ok()).unwrap_or_else(|| view.read().unwrap()) }
fn change(view: &RwLock<View>) -> RwLockWriteGuard<'_, View> { soon(|| view.try_write().ok()).unwrap_or_else(|| view.write().unwrap()) }

/// The database, and the one place to write to it. It reads like a `Reader`, and can move between threads.
pub struct Canon {
    r: Reader,
    store: Arc<Store>,
    _lock: File,
    path: PathBuf,
    pending: Ids<Arc<Node>>, // new nodes, written with the next transaction
    order: Vec<Hash>,
    unwritten: usize,
    mem_size: usize,
    fold: Option<Fold>,
    trash: Vec<btree_map::IntoIter<Key, Option<Slice>>>, // edits no longer needed, freed bit by bit
    trim: Option<Trim>,
    tree: Hash,
    live: u64, // bytes in the file that the tree needs
    tip: Hash,
    end: u64,
    alloc: u64,
    failed: bool,
    mark: Spot,         // the last commit whose edits are all in the tree: replay can start here
    fresh: Vec<Entry>,  // nodes not yet in the index file
    idx_len: u64,       // the valid part of the index file
    saved: Spot,        // the end of the log, and the mark, that it describes
    trim_after: u64,    // after a failed attempt, the file size at which to try again
    /// Logged edits, as bytes in memory, that start a fold. It is spread over the commits that log half as much again.
    pub fold_at: usize,
    /// Log growth (bytes) between saves of the index file, and about as much as one save writes.
    pub checkpoint_at: u64,
    /// When false, old versions are dropped and the file compacted, bit by bit, once it passes twice the size of its live data.
    pub keep_history: bool,
}

impl std::ops::Deref for Canon { type Target = Reader; fn deref(&self) -> &Reader { &self.r } }

fn side(path: &Path, ext: &str) -> PathBuf { let mut s = path.as_os_str().to_owned(); s.push(ext); s.into() }
/// Make a created or renamed file's name durable.
fn sync_dir(_path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()?;
    Ok(())
}

/// Put a new file in place of one that may still be in use.
fn replace(new: &Path, path: &Path) -> Result<()> {
    let Err(e) = std::fs::rename(new, path) else { return Ok(()) };
    if !cfg!(windows) { return Err(e) }
    // Windows may refuse to replace an open file, but lets it move aside. A crash in between is put right by `open`.
    let aside = side(path, ".replaced");
    std::fs::rename(path, &aside)?;
    if let Err(e) = std::fs::rename(new, path) { return std::fs::rename(&aside, path).and(Err(e)) }
    // the name stays taken until nobody has the file open, so give it one of its own
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let gone = side(&aside, &format!("-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed)));
    let _ = std::fs::rename(&aside, &gone).and_then(|_| std::fs::remove_file(&gone));
    Ok(())
}

impl Drop for Canon {
    fn drop(&mut self) {
        self.save_index(true);
        self.drop_trim(); // a fold in progress is simply left: its edits are in the log
    }
}

impl Canon {
    pub fn open(path: impl AsRef<Path>) -> Result<Canon> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        // the real file, however it was named: compaction replaces it
        let path = &*std::fs::canonicalize(&path).or_else(|_| {
            let (dir, name) = (path.as_ref().parent().filter(|p| !p.as_os_str().is_empty()), path.as_ref().file_name());
            Ok::<_, Error>(std::fs::canonicalize(dir.unwrap_or(Path::new(".")))?.join(name.ok_or(ErrorKind::InvalidInput)?))
        })?;
        let lock = opts.open(side(path, ".lock"))?;
        lock.try_lock().map_err(|_| Error::new(ErrorKind::WouldBlock, "database is in use"))?;
        let replaced = side(path, ".replaced"); // see `replace`
        if !path.exists() && replaced.exists() { std::fs::rename(&replaced, path)? }
        for old in std::fs::read_dir(path.parent().unwrap_or(path))?.flatten() {
            let (old, name) = (old.path(), replaced.as_os_str().as_encoded_bytes());
            if old.as_os_str().as_encoded_bytes().starts_with(name) { let _ = std::fs::remove_file(old); }
        }
        let _ = std::fs::remove_file(side(path, ".compact")); // left by an interrupted compaction
        let f = opts.open(path)?;
        let mut len = f.metadata()?.len();
        let mut head = Vec::new();
        (&f).take(8).read_to_end(&mut head)?;
        if head != MAGIC {
            let torn_creation = len <= 8 && head.iter().zip(MAGIC).all(|(a, b)| a == b || *a == 0);
            if !torn_creation && head != MAGIC_02 { return Err(bad("not a Canon file")) }
            write_at(&f, MAGIC, 0)?;
            f.sync_all()?;
            sync_dir(path)?;
            len = len.max(8);
        }
        let store = Arc::new(Store { f, index: Index::new(), replaced: AtomicBool::new(false) });
        let view = View { newest: None, mem: Edits::new(), aside: None, tree: empty(), store: store.clone() };
        let mut db = Canon {
            r: Reader::new(Arc::new(RwLock::new(view)), CACHE), store, _lock: lock, path: path.into(),
            pending: Ids::default(), order: vec![], unwritten: 0, mem_size: 0, fold: None, trash: vec![], trim: None,
            tree: empty(), live: 0, tip: [0; 32], end: 8, alloc: len, failed: false, mark: (8, [0; 32]), fresh: vec![],
            idx_len: 0, saved: (8, [0; 32]), trim_after: 0, fold_at: FOLD_AT, checkpoint_at: CHECKPOINT_AT, keep_history: true,
        };
        let mut proven = 0;
        let _ = db.load_index(&mut proven); // only a shortcut: without it, replay everything
        let was = db.tree;
        db.recover(len)?;
        if db.end < proven { return Err(bad("damaged history")) } // the index saw a later commit whole
        let used = db.last_used(db.end, len)?;
        if used > db.end {
            // a digest may itself end in zeros, so look a little past the last nonzero byte
            let from = db.end.max(used.saturating_sub(101));
            let mut data = vec![0; (len.min(used + 32) - from) as usize];
            read_at(&db.store.f, &mut data, from)?;
            if data.windows(101).skip((used.max(from + 101) - from - 101) as usize)
                .any(|w| w[..5] == *b"C\0\0\0\x60" && w[37..69] != db.tip) { return Err(bad("damaged history")) }
            (&db.store.f).seek(SeekFrom::Start(db.end))?;
            let mut torn = OpenOptions::new().append(true).create(true).open(side(path, ".torn"))?;
            std::io::copy(&mut (&db.store.f).take(used - db.end), &mut torn)?;
            db.store.f.set_len(db.end)?;
            db.store.f.sync_all()?;
            db.alloc = db.end;
        }
        db.view.write().unwrap().tree = db.tree;
        if db.tree != was { db.live = db.measure(&db.tree).unwrap_or(db.end) }
        db.save_index(false);
        Ok(db)
    }

    /// Another way to read, for another thread.
    pub fn reader(&self) -> Reader { Reader::new(self.view.clone(), READER_CACHE) }
    fn logged(&self) -> usize { look(&self.view).mem.len() }

    /// One past the last nonzero byte in `from..len`, or `from`.
    fn last_used(&self, from: u64, len: u64) -> Result<u64> {
        let (mut pos, mut used, mut buf) = (from, from, vec![0; 1 << 16]);
        while pos < len {
            let n = buf.len().min((len - pos) as usize);
            read_at(&self.store.f, &mut buf[..n], pos)?;
            if buf[..n].iter().fold(0, |a, b| a | b) != 0 { used = pos + 1 + buf[..n].iter().rposition(|&b| b != 0).unwrap() as u64 }
            pos += n as u64;
        }
        Ok(used)
    }

    /// Read the saved node index, as far as it matches this file: the log is a hash chain, so an equal digest means equal history.
    /// `proven` is how far the log is known to have been whole.
    fn load_index(&mut self, proven: &mut u64) -> Result<()> {
        let raw = std::fs::read(side(&self.path, ".idx"))?;
        let (mut p, mut entries) = (0, vec![]);
        while p < raw.len() {
            let n = be(take(&raw, &mut p, 4)?);
            let (body, sum) = (take(&raw, &mut p, n)?, take(&raw, &mut p, 32)?);
            if n < 121 || sha(&[IDX, body]) != *sum { return Err(bad("bad index")) }
            let (end, mark, live) = (be(&body[..8]) as u64, be(&body[40..48]) as u64, be(&body[112..120]) as u64);
            let mut there = [0; 32];
            read_at(&self.store.f, &mut there, end - 32)?;
            if there != body[8..40] { return Err(bad("stale index")) }
            *proven = end;
            entries.extend(body[121..].chunks_exact(44).map(|e| (hash_of(&e[..32]).unwrap(), be(&e[32..40]) as u64, be(&e[40..]) as u32)));
            if body[120] == 1 { continue } // more to come
            for (h, pos, len) in entries.drain(..) { self.store.index.insert(h, pos, len, false) }
            self.mark = (mark, hash_of(&body[48..80])?);
            (self.end, self.tip) = self.mark;
            (self.tree, self.live) = (hash_of(&body[80..112])?, live);
            (self.saved, self.idx_len) = ((end, self.mark.1), p as u64);
        }
        Ok(())
    }

    /// Add to the saved index: new nodes, the end of the log they reach, and where to start a replay.
    /// A failure costs only a slower open, so it is neither synced nor reported.
    fn save_index(&mut self, all: bool) {
        while !self.fresh.is_empty() || self.mark.1 != self.saved.1 {
            if !all && self.end < self.saved.0 + self.checkpoint_at { return }
            let rest = self.fresh.len().saturating_sub((self.checkpoint_at / 32).max(20) as usize);
            let part = self.fresh.split_off(rest);
            let mut body = [&self.end.to_be_bytes()[..], &self.tip, &self.mark.0.to_be_bytes(), &self.mark.1, &self.tree,
                &self.live.to_be_bytes(), &[(rest > 0) as u8]].concat();
            for (h, pos, len) in &part {
                body.extend(h);
                body.extend(pos.to_be_bytes());
                body.extend(len.to_be_bytes());
            }
            let sum = sha(&[IDX, &body]);
            let out = [&(body.len() as u32).to_be_bytes()[..], &body, &sum].concat();
            let done = OpenOptions::new().write(true).create(true).truncate(false).open(side(&self.path, ".idx")).and_then(|mut f| {
                f.set_len(self.idx_len)?;
                f.seek(SeekFrom::Start(self.idx_len))?;
                f.write_all(&out)
            });
            if done.is_err() { self.fresh.extend(part); return }
            self.idx_len += out.len() as u64;
            if rest == 0 { self.saved = (self.end, self.mark.1) }
            if !all { return }
        }
    }

    /// Replay the log from `self.end`, stopping at the first incomplete transaction.
    fn recover(&mut self, len: u64) -> Result<()> {
        // nodes the index already has are not read again here: their hashes are checked when they are first used
        let mut known: HashMap<u64, (Hash, u32)> = HashMap::new();
        for part in &self.store.index.0 {
            known.extend(part.read().unwrap().iter().filter(|(_, at)| at.pos >= self.end).map(|(h, at)| (at.pos, (*h, at.len))));
        }
        let mut r = BufReader::with_capacity(1 << 20, self.store.f.try_clone()?);
        r.seek(SeekFrom::Start(self.end))?;
        let (mut pos, mut nodes, mut edits, mut ids, mut base) = (self.end, vec![], vec![], vec![], None);
        let mut log: Vec<Edit> = vec![];
        let mut commits = vec![((self.end, self.tip), 0)]; // and how much of `log` came before each one ended
        while pos + 5 <= len {
            let mut head = [0; 5];
            r.read_exact(&mut head)?;
            let (kind, n, at) = (head[0], be(&head[1..]), pos + 5);
            pos = at + n as u64;
            if !b"NWFC".contains(&kind) || pos > len { break }
            if let Some((h, _)) = known.get(&at).filter(|k| kind == b'N' && k.1 == n as u32) {
                r.seek_relative(n as i64)?;
                ids.push(kind);
                ids.extend(h);
                continue;
            }
            let mut body = vec![0; n];
            r.read_exact(&mut body)?;
            if kind != b'C' {
                let h = sha(&[&body]);
                ids.push(kind);
                ids.extend(h);
                match kind { b'N' => nodes.push((h, at, n as u32)), b'W' => edits.push(body), _ => base = Some(body) }
                continue;
            }
            if n != 96 || body[32..64] != self.tip || body[64..] != sha(&[&ids, &body[..64]]) {
                if self.last_used(pos, len)? > pos { return Err(bad("corrupt commit")) }
                break;
            }
            for (h, pos, len) in nodes.drain(..) {
                self.store.index.insert(h, pos, len, true);
                self.fresh.push((h, pos, len));
            }
            let root = hash_of(&body[..32])?;
            if let Some(base) = base.take() {
                // the tree now has the edits up to `base`: keep the later ones
                let i = commits.iter().position(|c| c.0 .1[..] == base).ok_or_else(|| bad("corrupt commit"))?;
                let n = commits[i].1;
                log.drain(..n);
                commits.drain(..i);
                commits.iter_mut().for_each(|c| c.1 -= n);
                self.mark = commits[0].0;
            } else if root != self.tree {
                // the tree now has every edit before this transaction
                log.clear();
                self.mark = (self.end, self.tip);
                commits = vec![(self.mark, 0)];
            }
            for e in edits.drain(..) { edits_in(&Arc::new(e), &mut log)? }
            ids.clear();
            (self.tree, self.end, self.tip) = (root, pos, hash_of(&body[64..])?);
            if log.is_empty() { self.mark = (self.end, self.tip) }
            commits.push(((self.end, self.tip), log.len()));
        }
        self.mem_size = log.iter().map(size_in_mem).sum();
        change(&self.view).mem = log.into_iter().collect(); // sorts once, the last write of a key wins
        Ok(())
    }

    /// Bytes in the file that a snapshot needs. Reads only the upper levels.
    fn measure(&self, h: &Hash) -> Result<u64> {
        if *h == empty() { return Ok(0) }
        let n = self.node(h)?;
        let mut sum = n.raw.len() as u64 + 5;
        for i in 0..if n.level > 0 { n.len() } else { 0 } {
            let h = hash_of(n.val(i))?;
            sum += if n.level > 1 { self.measure(&h)? } else { self.store.index.get(&h).ok_or_else(|| bad("missing node"))?.1 as u64 + 5 };
        }
        Ok(sum)
    }

    /// Give back the space of old versions: rewrite the file with the current contents and the snapshots in `keep`.
    /// Root hashes do not change. Needs free disk space for the new copy; on error the old file stays as it was.
    pub fn compact(&mut self, keep: &[Hash]) -> Result<()> {
        self.fold_all()?;
        self.drop_trim();
        self.start_trim(keep)?;
        self.tidy(&[], 1.0)?;
        self.save_index(false);
        Ok(())
    }

    fn drop_trim(&mut self) {
        if self.trim.take().is_some() { let _ = std::fs::remove_file(side(&self.path, ".compact")); }
    }

    fn start_trim(&mut self, keep: &[Hash]) -> Result<()> {
        let mut f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(side(&self.path, ".compact"))?;
        f.set_permissions(self.store.f.metadata()?.permissions())?;
        f.write_all(MAGIC)?;
        self.trim = Some(Trim {
            f, keep: keep.iter().rev().copied().collect(), now: None, last: empty(), stack: vec![], index: Index::new(), fresh: vec![],
            ids: vec![], buf: vec![], dirty: 0, end: (8, [0; 32]), mark: (8, [0; 32]), at: None, edits: None,
            began: self.end, total: self.live + 1,
        });
        Ok(())
    }

    /// Move a compaction on to `target` (0 to 1). `edits` were just logged. If it cannot go on, the old file still serves.
    fn tidy(&mut self, edits: &[Arc<Bytes>], target: f64) -> Result<()> {
        let Some(mut t) = self.trim.take() else { return Ok(()) };
        if t.edits.is_some() { edits.iter().for_each(|e| t.log(e)) }
        let mut done = Ok(false);
        while let Ok(false) = done {
            if target < 1.0 && t.progress(self.logged()) >= target { break }
            done = self.tidy_step(&mut t).and_then(|over| { t.write(over)?; Ok(over) });
        }
        let done = match done {
            Ok(false) => { self.trim = Some(t); return Ok(()) }
            Ok(true) => self.swap(t),
            Err(e) => Err(e),
        };
        if done.is_err() {
            let _ = std::fs::remove_file(side(&self.path, ".compact"));
            self.trim_after = self.end + self.live;
        }
        done
    }

    /// Copy one node, one commit or a few edits. True when the copy has everything.
    fn tidy_step(&self, t: &mut Trim) -> Result<bool> {
        let next = if let Some((_, n, i)) = t.stack.last_mut() {
            if *i == n.len() {
                let (h, n, _) = t.stack.pop().unwrap();
                self.tidy_node(t, h, &n.raw);
                return Ok(false);
            }
            *i += 1;
            hash_of(n.val(*i - 1))?
        } else if let Some(root) = t.now.take() {
            t.commit(root);
            (t.last, t.mark, t.at, t.edits) = (root, t.end, None, None);
            return Ok(false);
        } else if let Some(root) = t.keep.pop().or((t.last != self.tree).then_some(self.tree)) {
            if root == t.last { return Ok(false) }
            t.now = Some(root);
            root
        } else {
            // the current tree is copied: now the edits that are not in it yet
            let (view, mut out) = (look(&self.view), vec![]);
            let some = edits_from(&view.mem, t.at.as_deref().map_or(Unbounded, Excluded)).take(256);
            let Some((k, n)) = some.inspect(|(k, v)| put_edit(&mut out, k, v.as_deref())).enumerate().last().map(|(i, (k, _))| (k.to_vec(), i + 1)) else { return Ok(true) };
            (t.at, t.edits) = (Some(k), Some(t.edits.unwrap_or(0) + n));
            t.log(&out);
            return Ok(false);
        };
        if next == empty() || t.index.get(&next).is_some() { return Ok(false) }
        let mut raw = self.buf.borrow_mut();
        self.load(&next, &mut raw, true)?; // check it again: damage must not be copied
        if raw[0] > 0 { t.stack.push((next, Node::parse(raw.clone())?, 0)) } else { self.tidy_node(t, next, &raw) }
        Ok(false)
    }

    fn tidy_node(&self, t: &mut Trim, h: Hash, raw: &[u8]) {
        let pos = t.end.0 + 5;
        t.frame(b'N', h, raw);
        t.index.insert(h, pos, raw.len() as u32, true);
        t.fresh.push((h, pos, raw.len() as u32));
    }

    /// Put the finished copy in place of the file.
    fn swap(&mut self, t: Trim) -> Result<()> {
        replace(&side(&self.path, ".compact"), &self.path)?;
        self.store.replaced.store(true, Relaxed);
        self.store = Arc::new(Store { f: t.f, index: t.index, replaced: AtomicBool::new(false) });
        change(&self.view).store = self.store.clone();
        self.now(|_| ());
        (self.end, self.tip) = t.end;
        (self.alloc, self.mark) = (self.end, t.mark);
        (self.fresh, self.idx_len, self.saved) = (t.fresh, 0, (0, [0; 32]));
        let done = sync_dir(&self.path);
        if done.is_err() { self.failed = true } // which of the two files a crash would leave is unknown
        done
    }

    /// Append one transaction and make it durable.
    fn append(&mut self, mut frames: Bytes, ids: &[u8], root: Hash) -> Result<()> {
        let digest = sha(&[ids, &root, &self.tip]);
        frames.extend(b"C\0\0\0\x60");
        frames.extend(root);
        frames.extend(self.tip);
        frames.extend(digest);
        let done = self.write_at_end(&frames);
        if done.is_err() { self.failed = true } // disk state unknown: reopen to recover
        done?;
        self.end += frames.len() as u64;
        self.tip = digest;
        Ok(())
    }

    fn write_at_end(&mut self, frames: &[u8]) -> Result<()> {
        let need = self.end + frames.len() as u64;
        if need > self.alloc && (frames.len() as u64) < PREALLOC / 4 {
            write_at(&self.store.f, &vec![0; (need + PREALLOC - self.alloc) as usize], self.alloc)?;
            self.store.f.sync_all()?;
            self.alloc = need + PREALLOC;
        }
        self.alloc = self.alloc.max(need);
        write_at(&self.store.f, frames, self.end)?;
        self.store.f.sync_data()
    }

    fn usable(&self) -> Result<()> { if self.failed { Err(bad("write failed earlier: reopen")) } else { Ok(()) } }

    /// Atomically and durably apply a batch. The tree (and root hash) catches up later, a little with each commit.
    pub fn commit(&mut self, changes: impl IntoIterator<Item = Change>) -> Result<()> {
        self.usable()?;
        let (mut bufs, mut buf, mut size) = (vec![], vec![], 0);
        for (k, v) in changes {
            if k.len() > MAX_KEY || v.as_ref().map_or(0, |v| v.len()) > MAX_VALUE { return Err(bad("too large")) }
            put_edit(&mut buf, &k, v.as_deref());
            if buf.len() > MAX_VALUE {
                size += buf.len();
                bufs.push(Arc::new(std::mem::take(&mut buf)));
            }
        }
        size += buf.len();
        if size == 0 { return Ok(()) }
        if !buf.is_empty() { bufs.push(Arc::new(buf)) }
        let mut edits = vec![];
        for b in &bufs { edits_in(b, &mut edits)? }
        let (count, weight) = (edits.len(), edits.iter().map(size_in_mem).sum::<usize>());
        if size > LOG_MAX {
            self.fold_all()?;
            self.start_fold(Arc::new(edits.into_iter().collect())); // unlogged, so nobody sees it until it is all in the tree
            return self.fold_all();
        }
        if self.mem_size > self.fold_at && self.fold.is_none() && self.trim.is_none() { self.set_aside() }
        self.fold_to((self.mem_size + weight) as f64 / (self.fold_at / 2) as f64)?;
        self.log(&bufs, self.folded())?;
        self.mem_size += weight;
        self.show(edits);
        self.upkeep(&bufs, count);
        Ok(())
    }

    /// Let readers see a commit: all of it at once, without making them wait while a large one is merged.
    fn show(&mut self, edits: Vec<Edit>) {
        if edits.len() <= MERGE { return change(&self.view).mem.extend(edits) }
        let edits: Arc<Edits> = Arc::new(edits.into_iter().collect());
        change(&self.view).newest = Some(edits.clone());
        let mut rest = edits.iter().map(|(k, v)| (k.clone(), v.clone())).peekable();
        while rest.peek().is_some() {
            let some: Vec<Edit> = rest.by_ref().take(MERGE).collect();
            change(&self.view).mem.extend(some);
        }
        change(&self.view).newest = None;
    }

    /// Set the logged edits aside to be folded into the tree.
    fn set_aside(&mut self) {
        let edits = {
            let mut view = change(&self.view);
            let edits = Arc::new(std::mem::take(&mut view.mem));
            view.aside = Some(edits.clone());
            edits
        };
        self.mem_size = 0;
        self.start_fold(edits);
    }
    fn start_fold(&mut self, todo: Arc<Edits>) {
        self.fold = Some(Fold {
            base: (self.end, self.tip), level: 0, todo, up: Edits::new(), cur: vec![], held: 0, last: 0, at: None,
            go: Go::ToNextChange, count: 0, delta: 0, done: None,
        });
    }
    /// Free edits bit by bit, once nobody else is using them.
    fn discard(&mut self, edits: Arc<Edits>) { if let Ok(edits) = Arc::try_unwrap(edits) { self.trash.push(edits.into_iter()) } }

    /// Move the fold on to `target` (0 to 1).
    fn fold_to(&mut self, target: f64) -> Result<()> {
        let Some(mut fold) = self.fold.take() else { return Ok(()) };
        let mut done = Ok(());
        while done.is_ok() && fold.done.is_none() && (target >= 1.0 || fold.progress() < target) {
            done = self.fold_step(&mut fold);
            if done.is_ok() && self.unwritten > FLUSH { done = self.log(&[], None) }
        }
        if done.is_err() { self.failed = true }
        self.fold = Some(fold);
        done
    }
    fn folded(&self) -> Option<(Hash, Spot)> { self.fold.as_ref().and_then(|f| f.done.map(|root| (root, f.base))) }

    /// Bring the tree fully up to date.
    fn fold_all(&mut self) -> Result<()> {
        self.usable()?;
        while self.fold.is_some() || self.logged() > 0 {
            if self.fold.is_none() { self.set_aside() }
            self.fold_to(1.0)?;
            self.log(&[], self.folded())?;
            self.upkeep(&[], usize::MAX);
        }
        Ok(())
    }

    /// After each transaction: small steps of the work that keeps the files in shape. Problems here do not undo the commit.
    fn upkeep(&mut self, edits: &[Arc<Bytes>], count: usize) {
        for _ in 0..count.saturating_mul(3).saturating_add(8) {
            let Some(t) = self.trash.last_mut() else { break };
            if t.next().is_none() { self.trash.pop(); }
        }
        if self.keep_history { self.drop_trim() }
        if let Some(t) = &self.trim {
            // finish before the log grows by the size of the live data, or by what starts the next fold
            let target = (self.end - t.began) as f64 / (t.total.max(4 * PREALLOC) as f64).min(self.fold_at as f64 * 0.35);
            let _ = self.tidy(edits, target);
        }
        self.save_index(false);
    }

    /// Write one transaction: new nodes, then a new root (which has the edits up to a given commit), then new edits.
    fn log(&mut self, edits: &[Arc<Bytes>], root: Option<(Hash, Spot)>) -> Result<()> {
        let (mut frames, mut ids, mut at) = (Vec::with_capacity(self.unwritten * 5 / 4 + 300), vec![], vec![]);
        let mut frame = |kind: u8, h: Hash, body: &[u8]| {
            frames.push(kind);
            frames.extend((body.len() as u32).to_be_bytes());
            frames.extend_from_slice(body);
            ids.push(kind);
            ids.extend(h);
            frames.len() - body.len()
        };
        for h in &self.order { at.push(frame(b'N', *h, &self.pending[h].raw)) }
        if let Some((_, base)) = &root { frame(b'F', sha(&[&base.1]), &base.1); }
        for e in edits { frame(b'W', sha(&[e]), e); }
        if frames.is_empty() { return Ok(()) }
        let start = self.end;
        self.append(frames, &ids, root.map_or(self.tree, |r| r.0))?;
        self.unwritten = 0;
        for (h, at) in std::mem::take(&mut self.order).into_iter().zip(at) {
            let n = self.pending.remove(&h).unwrap();
            let (pos, len) = (start + at as u64, n.raw.len() as u32);
            self.store.index.insert(h, pos, len, true);
            self.fresh.push((h, pos, len));
            if n.level > 0 || self.has_room(n.size()) { self.keep(h, n) }
        }
        if let Some((root, base)) = root {
            self.tree = root;
            let aside = {
                let mut view = change(&self.view);
                view.tree = root;
                view.aside.take()
            };
            self.mark = if edits.is_empty() && self.logged() == 0 { (self.end, self.tip) } else { base };
            if let Some(fold) = self.fold.take() {
                self.live = self.live.saturating_add_signed(fold.delta);
                self.discard(fold.todo);
            }
            if let Some(aside) = aside { self.discard(aside) }
            if !self.keep_history && self.trim.is_none() && self.end > self.trim_after.max(2 * self.live + 4 * PREALLOC) {
                if self.start_trim(&[]).is_err() { self.trim_after = self.end + self.live }
            }
        }
        Ok(())
    }

    fn node(&self, h: &Hash) -> Result<Arc<Node>> { self.pending.get(h).map_or_else(|| self.r.node(h), |n| Ok(n.clone())) }

    fn put(&mut self, raw: Bytes) -> Result<Hash> {
        let h = sha(&[&raw]);
        if self.store.index.get(&h).is_none() && !self.pending.contains_key(&h) {
            self.unwritten += raw.len();
            self.pending.insert(h, Arc::new(Node::parse(raw)?));
            self.order.push(h);
        }
        Ok(h)
    }

    /// The node of the tree at `level` that owns `key` (or follows it), and whether it is the last one.
    fn path(&self, level: u8, key: &[u8], after: bool) -> Result<(Hash, Arc<Node>, bool)> {
        let (mut h, mut last) = (self.tree, true);
        loop {
            let n = match self.at_hand(&h) {
                Some(n) => n,
                None => {
                    let mut raw = vec![];
                    self.load(&h, &mut raw, false)?;
                    let n = Arc::new(Node::parse(raw)?);
                    if n.level > 0 { self.keep(h, n.clone()) } // a leaf is about to be replaced
                    n
                }
            };
            if n.level == level { return Ok((h, n, last)) }
            let i = n.seek(key, after).min(n.len() - 1);
            last &= i == n.len() - 1;
            h = hash_of(n.val(i))?;
        }
    }

    /// Finish the node being filled and tell the level above.
    fn emit(&mut self, fold: &mut Fold) -> Result<()> {
        let raw = [&[fold.level][..], &(fold.held as u32).to_be_bytes(), &fold.cur].concat();
        fold.delta += raw.len() as i64 + 5;
        let last = fold.last + 2..fold.last + 2 + be(&fold.cur[fold.last..fold.last + 2]);
        let h = self.put(raw)?;
        fold.up.insert(Key::own(&fold.cur[last]), Some(Slice::whole(h.to_vec())));
        fold.cur.clear();
        fold.held = 0;
        Ok(())
    }

    /// Rewrite one node, or part of one if many edits fall into it.
    fn fold_step(&mut self, fold: &mut Fold) -> Result<()> {
        let (level, inside, from, todo) = (fold.level, fold.go == Go::InsideNode, fold.at.take(), fold.todo.clone());
        let mut todo = edits_from(&todo, from.as_deref().map_or(Unbounded, Excluded)).peekable();
        let (h, node, last) = match (&from, todo.peek()) {
            (Some(k), _) if fold.go != Go::ToNextChange => self.path(level, k, true)?,
            (_, Some((k, _))) => self.path(level, k, false)?,
            _ => return self.next_level(fold),
        };
        let mut j = if inside { node.seek(from.as_ref().unwrap(), true) } else { 0 };
        let max = if node.len() > 0 { node.key(node.len() - 1) } else { &[] };
        if !inside && node.len() > 0 {
            fold.up.insert(Key::own(max), None);
            fold.delta -= node.raw.len() as i64 + 5;
        }
        let mut seen = from.as_deref();
        for n in 0.. {
            // merge the node's entries with the changes that fall inside it
            let change = todo.peek().filter(|c| last || c.0[..] <= *max).copied();
            let entry = (j < node.len()).then(|| node.key(j));
            if entry.is_none() && change.is_none() {
                if last && fold.held > 0 { self.emit(fold)? }
                // with no chunk open, boundaries line up with the old tree again
                fold.go = if fold.held == 0 { Go::ToNextChange } else { Go::OnToNextNode };
                fold.at = if last { seen.map(|k| k.to_vec()) } else { Some(max.to_vec()) };
                if level == 0 { if let Some(n) = self.cache.borrow_mut().remove(&h) { self.cached.set(self.cached.get() - n.size()) } }
                break;
            }
            if n == 256 {
                (fold.go, fold.at) = (Go::InsideNode, seen.map(|k| k.to_vec()));
                break;
            }
            // an old entry that did not end its node has a key that does not close chunks
            let old_inner = j + 1 < node.len() && (level == 0 || j > 0);
            let (k, v, open) = match (entry, change) {
                (Some(e), c) if c.map_or(true, |c| e < &c.0[..]) => { j += 1; (e, Some(node.val(j - 1)), old_inner) }
                (e, Some((k, v))) => {
                    let same = e == Some(&k[..]);
                    if same { j += 1 }
                    todo.next();
                    fold.count += 1;
                    (&k[..], v.as_deref(), same && old_inner)
                }
                _ => unreachable!(),
            };
            seen = Some(k);
            let Some(v) = v else { continue };
            fold.last = fold.cur.len();
            fold.held += 1;
            put_edit(&mut fold.cur, k, Some(v)); // an entry looks the same in a node
            if fold.held >= 256 || !open && closes(level, fold.held, k) { self.emit(fold)? }
        }
        Ok(())
    }

    fn next_level(&mut self, fold: &mut Fold) -> Result<()> {
        if fold.level < self.node(&self.tree)?.level {
            let old = std::mem::replace(&mut fold.todo, Arc::new(std::mem::take(&mut fold.up)));
            self.discard(old);
            (fold.level, fold.at, fold.count) = (fold.level + 1, None, 0);
            return Ok(());
        }
        let new: Vec<(Bytes, Bytes)> = std::mem::take(&mut fold.up).into_iter().filter_map(|(k, v)| v.map(|v| (k.to_vec(), v.to_vec()))).collect();
        let mut root = if new.len() == 1 { hash_of(&new[0].1)? } else {
            build(new, fold.level + 1, &mut |raw| { fold.delta += raw.len() as i64 + 5; self.put(raw) })?
        };
        loop {
            let n = self.node(&root)?; // drop single-child roots
            if n.level == 0 || n.len() > 1 { break }
            fold.delta -= n.raw.len() as i64 + 5;
            root = hash_of(n.val(0))?;
        }
        fold.done = Some(root);
        Ok(())
    }

    /// The canonical root hash of the current contents. Folds every logged edit first, which can take a while: see `snapshot`.
    pub fn root(&mut self) -> Result<Hash> { self.fold_all()?; Ok(self.tree) }

    /// Three-way merge of `theirs` into the current state. Conflicting edits are an error.
    pub fn merge(&mut self, base: Hash, theirs: Hash) -> Result<()> {
        let head = self.root()?;
        let ours: BTreeMap<Bytes, Option<Bytes>> = self.diff(base, head)?.into_iter().map(|(k, _, v)| (k, v)).collect();
        let mut changes = vec![];
        for (k, _, new) in self.diff(base, theirs)? {
            if ours.get(&k).is_some_and(|v| *v != new) { return Err(bad("merge conflict")) }
            changes.push((k, new));
        }
        self.commit(changes)
    }

    /// Fetch only the nodes we lack from a peer, verify hashes and shape, adopt its root.
    pub fn pull(&mut self, peer: &dyn Fn(&Hash) -> Result<Bytes>, root: Hash) -> Result<()> {
        self.fold_all()?;
        if root == self.tree { return Ok(()) }
        let done = (|| {
            if root != empty() {
                let n = if self.store.index.get(&root).is_some() { self.node(&root)? } else { Arc::new(Node::parse(peer(&root)?)?) };
                if n.level > 0 && n.len() < 2 { return Err(bad("peer sent a bad tree")) }
                self.visit(peer, root, n.level, None, None, true)?;
            }
            let live = self.order.iter().map(|h| self.pending[h].raw.len() as u64 + 5).sum::<u64>();
            self.log(&[], Some((root, (self.end, self.tip))))?;
            self.live = self.measure(&root).unwrap_or(live);
            self.upkeep(&[], 0);
            Ok(())
        })();
        self.pending.clear();
        self.order.clear();
        self.unwritten = 0;
        done
    }

    fn visit(&mut self, peer: &dyn Fn(&Hash) -> Result<Bytes>, h: Hash, level: u8, lo: Option<&[u8]>, hi: Option<&[u8]>, last: bool) -> Result<()> {
        let need = |ok: bool| if ok { Ok(()) } else { Err(bad("peer sent a bad tree")) };
        let known = self.store.index.get(&h).is_some() || self.pending.contains_key(&h);
        let n = if known {
            self.node(&h)?
        } else {
            let raw = peer(&h)?;
            need(sha(&[&raw]) == h)?;
            Arc::new(Node::parse(raw)?)
        };
        need(n.len() > 0 && n.level == level)?;
        let end = n.len() - 1;
        need(hi.map_or(true, |hi| n.key(end) == hi) && (last || closes(level, n.len(), n.key(end))))?;
        if known {
            // inside is already valid: check only its two edges
            let mut left = n.clone();
            while left.level > 0 { left = self.node(&hash_of(left.val(0))?)? }
            need(lo.map_or(true, |lo| left.key(0) > lo))?;
            let mut right = n;
            while right.level > 0 && !last {
                right = self.node(&hash_of(right.val(right.len() - 1))?)?;
                need(closes(right.level, right.len(), right.key(right.len() - 1)))?;
            }
            return Ok(());
        }
        need(lo.map_or(true, |lo| n.key(0) > lo))?;
        for i in 0..=end {
            let v = n.val(i).len();
            need(n.key(i).len() <= MAX_KEY && if level > 0 { v == 32 } else { v <= MAX_VALUE })?;
        }
        for i in 0..end { need(n.key(i) < n.key(i + 1) && !closes(level, i + 1, n.key(i)))? }
        if level > 0 {
            for i in 0..n.len() {
                let lo = if i > 0 { Some(n.key(i - 1)) } else { lo };
                self.visit(peer, hash_of(n.val(i))?, level - 1, lo, Some(n.key(i)), last && i == end)?;
            }
        }
        self.pending.insert(h, n);
        self.order.push(h);
        Ok(())
    }
}

#[test]
fn live_size_is_what_compaction_keeps() {
    let dir = std::env::temp_dir().join(format!("canon-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut db = Canon::open(dir.join("db")).unwrap();
    let mut x = 7u64;
    for n in [0u64, 10, 50_000, 3, 900, 49_000, 1] {
        for add in [true, false] {
            db.commit((0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; ((x % 60_000).to_string().into(), add.then(|| vec![n as u8; 20])) })).unwrap();
            db.root().unwrap();
            assert_eq!(db.live, db.measure(&db.tree).unwrap());
        }
        db.compact(&[]).unwrap();
        if db.tree != empty() { assert_eq!(db.end, 8 + db.live + 101) }
    }
    for left in [20_000, 300, 40, 5, 0] {
        db.commit((left..60_000).map(|i| (i.to_string().into(), None))).unwrap(); // shrink it, level by level
        let root = db.root().unwrap();
        assert!(db.check(root).unwrap());
        assert_eq!(db.live, db.measure(&root).unwrap());
    }
}
