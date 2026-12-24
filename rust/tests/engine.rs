use canon::{verify, Canon, Change};
use std::collections::BTreeMap;
use std::path::PathBuf;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 % n }
}
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("canon-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn put(k: &str, v: &str) -> Change { (k.into(), Some(v.into())) }
/// Length up to the last nonzero byte: what follows is preallocated space.
fn used(p: &std::path::Path) -> usize { std::fs::read(p).unwrap().iter().rposition(|&b| b != 0).unwrap() + 1 }
fn all(db: &Canon, root: [u8; 32]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut m = BTreeMap::new();
    db.scan(root, &[], None, &mut |k, v| { m.insert(k.to_vec(), v.to_vec()); }).unwrap();
    m
}

#[test]
fn random_ops_stay_canonical() {
    let d = dir("random");
    for seed in 1..9 {
        let mut r = Rng(seed * 0x9E3779B97F4A7C15);
        let path = d.join(seed.to_string());
        let small = |mut db: Canon| { db.checkpoint_at = 0; db.cache_bytes.set([256 << 20, 200_000, 20_000, 0][seed as usize % 4]); db.fold_at = [64 << 20, 100_000, 9000, 2000][seed as usize / 2 % 4]; db };
        let (mut db, mut peer) = (small(Canon::open(&path).unwrap()), small(Canon::open(d.join(format!("peer{seed}"))).unwrap()));
        let mut model = BTreeMap::new();
        let mut snaps: Vec<([u8; 32], BTreeMap<Vec<u8>, Vec<u8>>)> = vec![];
        for step in 0..300 {
            let n = [1, 1, 2, 5, 40, 700][r.below(6) as usize];
            let deleting = r.below(10) < 3;
            let batch: Vec<Change> = (0..if step % 71 == 70 { 3000 } else { n }).map(|_| {
                let k = format!("k{}", r.below(3000)).into_bytes();
                (k, (!deleting && step % 71 != 70).then(|| vec![r.below(256) as u8; r.below(8) as usize]))
            }).collect();
            for (k, v) in &batch { match v { Some(v) => model.insert(k.clone(), v.clone()), None => model.remove(k) }; }
            db.commit(batch).unwrap();
            let k = format!("k{}", r.below(3000)).into_bytes();
            assert_eq!(db.get(&k).unwrap(), model.get(&k).cloned());
            let mut end = || format!("k{}", r.below(320)).into_bytes();
            let (lo, hi) = (end(), end());
            let want: Vec<_> = model.iter().filter(|(k, _)| **k >= lo && **k < hi).map(|(k, v)| (k.clone(), v.clone())).collect();
            assert_eq!(range(&db, &lo, Some(&hi)), want);
            if step % 10 == 0 { for i in 0..3010 { let k = format!("k{i}").into_bytes(); assert_eq!(db.get(&k).unwrap().as_ref(), model.get(&k)); } }
            if step % 17 == 0 { drop(db); db = small(Canon::open(&path).unwrap()); } // replay unfolded edits
            if step % 5 != 0 { continue }
            if step % 2 == 0 && r.below(3) > 0 { continue } // let some folds run on
            let root = db.root().unwrap();
            assert!(db.check(root).unwrap(), "not canonical: seed {seed} step {step}");
            assert_eq!(all(&db, root), model);
            for _ in 0..8 {
                let mut end = || format!("{}{}", ["", "a", "k", "k", "k1", "k29", "z"][r.below(7) as usize], r.below(300)).into_bytes();
                let (lo, hi, mut got) = (end(), end(), vec![]);
                db.scan(root, &lo, Some(&hi), &mut |k, v| got.push((k.to_vec(), v.to_vec()))).unwrap();
                assert_eq!(got, model.iter().filter(|(k, _)| **k >= lo && **k < hi).map(|(k, v)| (k.clone(), v.clone())).collect::<Vec<_>>());
                assert_eq!(db.get(&lo).unwrap().as_ref(), model.get(&lo));
            }
            let mut proof = db.prove(root, &k).unwrap();
            assert_eq!(verify(root, &k, &proof).unwrap(), model.get(&k).cloned());
            proof.push(b"more".to_vec());
            assert!(verify(root, &k, &proof).is_err());
            assert!(verify(root, &k, &proof[..proof.len() - 2]).is_err());
            if let Some((old, was)) = snaps.get(r.below(snaps.len().max(1) as u64) as usize) {
                let got = db.diff(*old, root).unwrap();
                let want = was.keys().chain(model.keys()).collect::<std::collections::BTreeSet<_>>();
                for i in (0..3010).step_by(37) { let k = format!("k{i}").into_bytes(); assert_eq!(db.get_at(*old, &k).unwrap().as_ref(), was.get(&k)); }
                assert_eq!(got.len(), want.into_iter().filter(|k| was.get(*k) != model.get(*k)).count());
                assert!(got.iter().all(|(k, a, b)| a.as_ref() == was.get(k) && b.as_ref() == model.get(k)));
            }
            snaps.push((root, model.clone()));
            let i = if step % 3 == 0 { r.below(snaps.len() as u64) as usize } else { snaps.len() - 1 };
            peer.pull(&|h| db.raw(h), snaps[i].0).unwrap();
            assert_eq!(all(&peer, snaps[i].0), snaps[i].1);
            if step % 35 != 0 { continue }
            // compact, keeping a few old snapshots: they and the current state must be all that is left
            let keep: Vec<[u8; 32]> = (0..r.below(4)).map(|_| snaps[r.below(snaps.len() as u64) as usize].0).collect();
            let empty: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest([0; 5]).into(); // always readable
            let gone: Vec<[u8; 32]> = snaps.iter().map(|s| s.0).filter(|h| *h != root && !keep.contains(h)).collect();
            db.compact(&keep).unwrap();
            for reopen in 0..3 {
                if reopen > 0 { drop(db); db = small(Canon::open(&path).unwrap()) }
                if reopen == 1 { std::fs::remove_file(d.join(format!("{seed}.idx"))).unwrap() } // next time, replay it all
                assert_eq!(db.root().unwrap(), root);
                snaps.retain(|(h, _)| *h == root || keep.contains(h));
                for (h, was) in &snaps { assert_eq!(&all(&db, *h), was); assert!(db.check(*h).unwrap()) }
                for h in &gone { assert!(*h == empty || db.raw(h).is_err()) }
            }
        }
    }
}

#[test]
fn crash_and_damage() {
    let d = dir("crash");
    let p = d.join("db");
    let mut db = Canon::open(&p).unwrap();
    db.commit([put("a", "1")]).unwrap();
    let logged = used(&p);
    db.root().unwrap();
    db.commit([put("b", "2")]).unwrap();
    drop(db);
    let len = used(&p);
    let data = std::fs::read(&p).unwrap()[..len].to_vec();
    for n in 0..=data.len() {
        for zeros in if n < 8 { vec![0, 8 - n] } else { vec![0, 300] } { // crash after every byte, with and without preallocated space
            let mut cut = data[..n].to_vec();
            cut.resize(n + zeros, 0);
            std::fs::write(&p, &cut).unwrap();
            let _ = std::fs::remove_file(d.join("db.idx"));
            let db = Canon::open(&p).unwrap();
            assert_eq!(db.get(b"a").unwrap().is_some(), n >= logged);
            assert_eq!(db.get(b"b").unwrap().is_some(), n == data.len());
        }
    }
    std::fs::write(&p, &data).unwrap();
    Canon::open(&p).unwrap().commit([put("c", "3")]).unwrap();
    let three = std::fs::read(&p).unwrap()[..used(&p) + 300].to_vec();
    let end = three.len() - 300;
    for i in 0..three.len() {
        let mut bad = three.clone();
        bad[i] ^= 0x2D; // flip every byte, one at a time
        std::fs::write(&p, &bad).unwrap();
        let _ = std::fs::remove_file(d.join("db.idx"));
        match Canon::open(&p) {
            Err(_) => assert_eq!(std::fs::read(&p).unwrap(), bad, "damaged file was modified"),
            Ok(db) => {
                let kept = db.get(b"c").unwrap().is_some();
                assert!(db.get(b"b").unwrap().is_some() && (i >= end && kept || i >= data.len() && i < end && !kept), "silent loss at {i}");
            }
        }
    }
}

#[test]
fn hostile_peer_and_merge() {
    let d = dir("peer");
    let mut db = Canon::open(d.join("db")).unwrap();
    db.commit((0..2000).map(|i| put(&format!("k{i:06}"), "v"))).unwrap();
    let base = db.root().unwrap();
    // a single oversized leaf with a correct hash but the wrong shape
    let mut leaf = vec![0u8, 0, 0, 1, 44];
    for i in 0..300u32 { leaf.extend([0, 7]); leaf.extend(format!("x{i:06}").bytes()); leaf.extend([0, 0, 0, 1, b'v']); }
    let h: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&leaf).into();
    assert!(db.pull(&|_| Ok(leaf.clone()), h).is_err());
    assert_eq!(db.root().unwrap(), base);
    // the right shape, but keys or values at and past the size limits
    for (k, v, ok) in [(4096, 1 << 20, true), (4097, 1, false), (65535, 1, false), (1, (1 << 20) + 1, false)] {
        let mut leaf = vec![0u8, 0, 0, 0, 1];
        leaf.extend((k as u16).to_be_bytes());
        leaf.extend(vec![b'k'; k]);
        leaf.extend((v as u32).to_be_bytes());
        leaf.extend(vec![b'v'; v]);
        let h: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&leaf).into();
        assert_eq!(db.pull(&|_| Ok(leaf.clone()), h).is_ok(), ok, "key of {k}, value of {v}");
        assert_eq!(db.root().unwrap(), if ok { h } else { base });
        db.pull(&|_| unreachable!(), base).unwrap();
    }
    db.commit([put("k000001", "theirs")]).unwrap();
    let theirs = db.root().unwrap();
    db.commit([put("k000001", "v"), put("k001500", "ours")]).unwrap();
    db.merge(base, theirs).unwrap();
    assert_eq!(db.get(b"k000001").unwrap().unwrap(), b"theirs");
    assert_eq!(db.get(b"k001500").unwrap().unwrap(), b"ours");
    db.commit([put("k000001", "other")]).unwrap();
    assert!(db.merge(base, theirs).is_err());
}

#[test]
fn checkpoint_is_only_a_shortcut() {
    let d = dir("checkpoint");
    let (p, idx) = (d.join("db"), d.join("db.idx"));
    let row = |i: usize, v: &str| put(&format!("k{i:04}"), v);
    let open = || { let mut db = Canon::open(&p).unwrap(); db.checkpoint_at = 0; db };
    let read = |db: &Canon| (0..40).map(|i| db.get(format!("k{i:04}").as_bytes())).collect::<Vec<_>>();
    let good = |db: &Canon| read(db).into_iter().map(|v| v.unwrap()).collect::<Vec<_>>();

    let mut db = open();
    db.commit((0..40).map(|i| row(i, "one"))).unwrap();
    db.root().unwrap();
    drop(db);
    let (file1, idx1) = (std::fs::read(&p).unwrap(), std::fs::read(&idx).unwrap());
    let one = good(&open());
    let mut db = open();
    db.commit([row(3, "two")]).unwrap();
    db.root().unwrap();
    db.commit([row(4, "three")]).unwrap(); // logged after the checkpoint
    drop(db);
    let (file2, idx2) = (std::fs::read(&p).unwrap(), std::fs::read(&idx).unwrap());
    let two = good(&open());
    for _ in 0..3 { assert_eq!(good(&open()), two) } // closing with unfolded edits must not drop them
    assert!(idx1 != idx2 && one != two);

    // any mix of old and new, and any damage to the checkpoint, gives the same contents as a full replay
    for (file, idx_bytes, want) in [(&file2, &idx1, &two), (&file1, &idx2, &one), (&file1, &idx1, &one), (&file2, &vec![], &two)] {
        std::fs::write(&p, file).unwrap();
        std::fs::write(&idx, idx_bytes).unwrap();
        assert_eq!(&good(&open()), want);
    }
    for i in 0..idx2.len() {
        for cut in [false, true] {
            let mut b = idx2.clone();
            if cut { b.truncate(i) } else { b[i] ^= 0x2D }
            std::fs::write(&p, &file2).unwrap();
            std::fs::write(&idx, &b).unwrap();
            assert_eq!(good(&open()), two);
        }
    }
    // damage to the database itself: refused at open or on read, or harmless, but never a wrong answer
    let len = file2.iter().rposition(|&b| b != 0).unwrap() + 1;
    let last = len - (101 + 5 + 2 + 5 + 4 + 5); // the final logged commit
    for i in 0..len {
        let mut b = file2[..len + 300].to_vec();
        b[i] ^= 0x2D;
        std::fs::write(&p, &b).unwrap();
        std::fs::write(&idx, &idx2).unwrap();
        if let Ok(db) = Canon::open(&p) {
            for (j, v) in read(&db).into_iter().enumerate() {
                if let Ok(v) = v { assert!(v == two[j] || i >= last && j == 4, "wrong answer for {j} after damage at {i}") }
            }
        }
    }
    // cut the file anywhere: the newer checkpoint must not hide or invent anything
    for n in 8..=len {
        std::fs::write(&p, &file2[..n]).unwrap();
        std::fs::write(&idx, &idx2).unwrap();
        let with = good(&open());
        std::fs::write(&p, &file2[..n]).unwrap();
        let _ = std::fs::remove_file(&idx);
        assert_eq!(with, good(&open()), "cut at {n}");
    }
}

#[test]
fn dropping_history_bounds_the_file() {
    let d = dir("history");
    let mut size = vec![];
    for keep in [true, false] {
        let p = d.join(keep.to_string());
        let open = || { let mut db = Canon::open(&p).unwrap(); db.keep_history = keep; db };
        let (mut db, mut r, mut model, mut most) = (open(), Rng(7), BTreeMap::new(), 0);
        for round in 0..60 {
            let rows = if round == 0 { 20_000 } else { 1000 };
            let batch: Vec<Change> = (0..rows).map(|i| {
                let k = if round == 0 { i } else { r.below(20_000) };
                (format!("k{k:06}").into_bytes(), Some(vec![r.below(256) as u8; 100]))
            }).collect();
            for (k, v) in &batch { model.insert(k.clone(), v.clone().unwrap()); }
            db.commit(batch).unwrap();
            let root = db.root().unwrap();
            if round % 20 == 19 { drop(db); db = open(); assert_eq!(all(&db, root), model) }
            most = most.max(std::fs::metadata(&p).unwrap().len());
        }
        size.push(most);
    }
    // 20,000 rows are 2.3 MB; the limit is twice that plus the 4 MB of space kept ahead of the log, plus one more round
    assert!(size[0] > 60 << 20 && size[1] < 18 << 20, "{size:?}");
}

#[test]
fn compaction_failures_leave_the_old_file() {
    let d = dir("compact");
    let p = d.join("db");
    let row = |i: usize, v: &str| put(&format!("k{i:04}"), v);
    let mut db = Canon::open(&p).unwrap();
    db.commit((0..500).map(|i| row(i, "one"))).unwrap();
    let old = db.root().unwrap();
    db.commit([row(1, "two")]).unwrap();
    let root = db.root().unwrap();
    // an unknown snapshot
    assert!(db.compact(&[[9; 32]]).is_err());
    // damage to a leaf that was already read and checked: found again, not copied
    let before = std::fs::read(&p).unwrap();
    let at = before.windows(5).enumerate().filter(|(_, w)| w == b"k0400").nth(1).unwrap().0; // the first is in the log
    let mut hurt = before.clone();
    hurt[at + 9] ^= 1;
    std::fs::write(&p, &hurt).unwrap();
    assert!(db.compact(&[]).is_err());
    assert_eq!(std::fs::read(&p).unwrap(), hurt);
    std::fs::write(&p, &before).unwrap();
    assert!(!d.join("db.compact").exists());
    db.commit([row(2, "three")]).unwrap(); // still in use as before
    drop(db);
    // a half-written copy from a crash is ignored and removed
    std::fs::write(d.join("db.compact"), &before[..before.len() / 2]).unwrap();
    let db = Canon::open(&p).unwrap();
    assert!(!d.join("db.compact").exists());
    assert_eq!(db.get(b"k0002").unwrap().unwrap(), b"three");
    assert_eq!(db.get_at(old, b"k0001").unwrap().unwrap(), b"one");
    // Windows may need two steps to replace the file: a crash between them is undone, one after them is tidied up
    drop(db);
    std::fs::rename(&p, d.join("db.replaced")).unwrap();
    let db = Canon::open(&p).unwrap();
    assert_eq!(db.get(b"k0002").unwrap().unwrap(), b"three");
    drop(db);
    std::fs::write(d.join("db.replaced"), b"an older version").unwrap();
    std::fs::write(d.join("db.replaced-12-3"), b"an even older version").unwrap();
    let mut db = Canon::open(&p).unwrap();
    assert_eq!(db.get(b"k0002").unwrap().unwrap(), b"three");
    assert!(!d.join("db.replaced").exists() && !d.join("db.replaced-12-3").exists());
    let idle = db.reader(); // keeps the present file open, and must not be in the way
    for _ in 0..3 { db.commit([row(9, "nine")]).unwrap(); db.compact(&[old, root]).unwrap(); }
    assert_eq!(idle.get(b"k0009").unwrap().unwrap(), b"nine");
    // through a link, the real file is replaced; its permissions stay
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        drop(db);
        std::os::unix::fs::symlink("db", d.join("link")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        db = Canon::open(d.join("link")).unwrap();
        assert!(Canon::open(&p).is_err(), "opened twice through a link");
        db.compact(&[root]).unwrap();
        assert!(d.join("link").is_symlink());
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    }
    db.compact(&[root]).unwrap();
    db.commit([row(3, "four")]).unwrap(); // the log goes on in the new file
    drop(db);
    let db = Canon::open(&p).unwrap();
    assert_eq!([&b"k0002"[..], b"k0003"].map(|k| db.get(k).unwrap().unwrap()), [b"three".to_vec(), b"four".to_vec()]);
    assert_eq!(db.get_at(root, b"k0002").unwrap().unwrap(), b"one");
    assert!(db.get_at(old, b"k0001").is_err());
}

/// Commits with a fold always under way: the file, the index file and the contents after each one.
fn busy(d: &std::path::Path, keep: bool) -> (Vec<u8>, Vec<Vec<u8>>, Vec<(usize, BTreeMap<Vec<u8>, Vec<u8>>)>) {
    let p = d.join("db");
    let open = || { let mut db = Canon::open(&p).unwrap(); (db.fold_at, db.checkpoint_at, db.keep_history) = (6000, 700, keep); db };
    let (mut db, mut r, mut model) = (open(), Rng(99), BTreeMap::new());
    let (mut states, mut idx) = (vec![(0, model.clone())], vec![vec![]]);
    let (mut known, mut whole) = (vec![], None);
    for step in 0..260 {
        let batch: Vec<Change> = (0..1 + r.below(6)).map(|_| {
            (format!("k{:03}", r.below(400)).into_bytes(), (r.below(5) > 0).then(|| vec![r.below(255) as u8 + 1; 1 + r.below(30) as usize]))
        }).collect();
        for (k, v) in &batch { match v { Some(v) => model.insert(k.clone(), v.clone()), None => model.remove(k) }; }
        db.commit(batch).unwrap();
        if step % 40 == 39 { drop(db); db = open() }
        for (k, v) in &model { assert_eq!(db.get(k).unwrap().as_ref(), Some(v)) }
        assert_eq!(range(&db, &[], None).into_iter().collect::<BTreeMap<_, _>>(), model);
        states.push((used(&p), model.clone()));
        let now = std::fs::read(d.join("db.idx")).unwrap_or_default();
        if step > 100 && now.len() > known.len() && !known.is_empty() { whole = Some((std::fs::read(&p).unwrap()[..used(&p)].to_vec(), now.clone(), states[states.len() - 2].0, model.clone())) }
        known = now;
        if step % 20 == 0 { idx.push(std::fs::read(d.join("db.idx")).unwrap_or_default()) }
    }
    let was = db.snapshot();
    assert!(db.check(was).unwrap());
    // the index file has seen the final commit whole: damage to it is damage, never a torn write
    // (except in its digest, the last 32 bytes: then the index file looks like one from another copy of the database)
    let (file, index, start, model_then) = whole.unwrap();
    let q = d.join("whole");
    for i in start..file.len() - 32 {
        let mut b = file.clone();
        b[i] ^= 0x2D;
        std::fs::write(&q, &b).unwrap();
        std::fs::write(d.join("whole.idx"), &index).unwrap();
        if let Ok(db) = Canon::open(&q) { if let Ok(m) = contents(&db) { assert!(m == model_then, "lost a commit after damage at {i}") } }
    }
    idx.push(std::fs::read(d.join("db.idx")).unwrap());
    let file = std::fs::read(&p).unwrap()[..used(&p)].to_vec();
    let root = db.root().unwrap();
    assert!(db.check(root).unwrap() && all(&db, root) == model);
    (file, idx, states)
}
fn contents(db: &Canon) -> std::io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut m = BTreeMap::new();
    for i in 0..400 { let k = format!("k{i:03}").into_bytes(); if let Some(v) = db.get(&k)? { m.insert(k, v); } }
    Ok(m)
}

#[test]
fn crash_and_damage_during_folds() {
    let d = dir("busy");
    let (file, idx, states) = busy(&d, true);
    assert!(file.windows(5).filter(|w| w == b"F\0\0\0\x20").count() > 5, "too few folds to test");
    let (p, side) = (d.join("db"), d.join("db.idx"));
    let mut cuts: Vec<usize> = states.iter().flat_map(|s| [s.0.saturating_sub(1), s.0, s.0 + 1]).chain((8..file.len()).step_by(41)).collect();
    cuts.retain(|&n| n >= 8 && n <= file.len());
    for (i, n) in cuts.into_iter().enumerate() {
        // cut it: exactly the commits that fit are there, whatever index file is beside it
        let mut b = file[..n].to_vec();
        if i % 2 == 0 { b.resize(n + 300, 0) }
        std::fs::write(&p, &b).unwrap();
        std::fs::write(&side, &idx[i % idx.len()]).unwrap();
        let mut db = Canon::open(&p).unwrap();
        let want = &states.iter().rev().find(|s| s.0 <= n).unwrap().1;
        assert_eq!(&contents(&db).unwrap(), want, "cut at {n}");
        if i % 5 == 0 { let root = db.root().unwrap(); assert!(all(&db, root) == *want && db.check(root).unwrap()) }
    }
    for i in (0..file.len()).step_by(23) {
        // damage it: refused at open or on reading, or harmless
        let mut b = file.clone();
        b[i] ^= 0x2D;
        std::fs::write(&p, &b).unwrap();
        std::fs::write(&side, &idx[i % idx.len()]).unwrap();
        let Ok(db) = Canon::open(&p) else { continue };
        let last = i >= states[states.len() - 2].0; // damage to the final commit alone looks like a torn write
        if let Ok(m) = contents(&db) { assert!(m == states[states.len() - 1].1 || last && m == states[states.len() - 2].1, "wrong contents after damage at {i}") }
    }
}

#[test]
fn cleanup_runs_alongside_commits() {
    let d = dir("tidy");
    let p = d.join("db");
    let open = || { let mut db = Canon::open(&p).unwrap(); (db.keep_history, db.fold_at, db.checkpoint_at) = (false, 300_000, 2000); db };
    let (mut db, mut r, mut model) = (open(), Rng(5), BTreeMap::new());
    let (mut shrunk, mut part, mut size, mut most, mut after) = (0, 0, 0, 0, 9);
    for step in 0..6000 {
        let n = if step % 1500 == 700 { 3000 } else { 1 + r.below(20) };
        let batch: Vec<Change> = (0..n).map(|_| (format!("k{:05}", r.below(20_000)).into_bytes(), (r.below(9) > 0).then(|| vec![r.below(256) as u8; 100]))).collect();
        for (k, v) in &batch { match v { Some(v) => model.insert(k.clone(), v.clone()), None => model.remove(k) }; }
        db.commit(batch).unwrap();
        let now = std::fs::metadata(&p).unwrap().len();
        if now < size { (shrunk, after) = (shrunk + 1, 0) }
        if after < 4 {
            // just swapped: the new file alone must have every commit, those made during the cleanup too,
            // with no index file or with one that is still being written
            let copy = d.join("copy");
            std::fs::copy(&p, &copy).unwrap();
            let _ = std::fs::remove_file(d.join("copy.idx"));
            if after > 0 { std::fs::copy(d.join("db.idx"), d.join("copy.idx")).unwrap(); }
            let mut db = Canon::open(&copy).unwrap();
            let root = db.root().unwrap();
            assert!(all(&db, root) == model, "a cleanup lost commits");
        }
        after += 1;
        (size, most) = (now, most.max(now));
        part += d.join("db.compact").exists() as u32;
        for _ in 0..5 { let k = format!("k{:05}", r.below(20_000)).into_bytes(); assert_eq!(db.get(&k).unwrap().as_ref(), model.get(&k)) }
        if step % 777 == 0 { let root = db.root().unwrap(); assert!(all(&db, root) == model && db.check(root).unwrap()) }
        if step % 1000 == 999 {
            drop(db);
            assert!(!d.join("db.compact").exists());
            if step % 2000 == 999 { std::fs::remove_file(d.join("db.idx")).unwrap() }
            db = open();
            let root = db.root().unwrap();
            assert_eq!(all(&db, root), model);
        }
    }
    assert!(shrunk > 5 && part > 100, "{shrunk} cleanups, seen under way {part} times");
    assert!(most < 16 << 20, "{most}");
}

#[test]
fn many_new_keys_in_one_place() {
    // all of them belong to one node of the old tree, so the fold must stop and go on inside it
    let d = dir("place");
    for (name, first) in [("end", 500_000), ("start", 0), ("middle", 250_000)] {
        let mut db = Canon::open(d.join(name)).unwrap();
        db.fold_at = 40_000;
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = (0..500).map(|i| (format!("k{:06}", 100 + i * 999).into_bytes(), b"old".to_vec())).collect();
        db.commit(model.iter().map(|(k, v)| (k.clone(), Some(v.clone())))).unwrap();
        db.root().unwrap();
        for part in 0..60 {
            let batch: Vec<Change> = (0..50).map(|i| (format!("k{:06}", first + part * 50 + i).into_bytes(), Some(b"new".to_vec()))).collect();
            for (k, v) in &batch { model.insert(k.clone(), v.clone().unwrap()); }
            db.commit(batch).unwrap();
        }
        let root = db.root().unwrap();
        assert!(all(&db, root) == model && db.check(root).unwrap(), "{name}");
    }
}

#[test]
fn boundary_found_again_in_an_upper_level() {
    // five keys that each end a leaf; `a` also ends an upper node, and `b`, first in the next one, would if it were not first
    let ends = |level: u8, i: u32| <sha2::Sha256 as sha2::Digest>::digest([&[level][..], format!("{i:07}").as_bytes()].concat())[0] < 8;
    let mut next = 0;
    let mut find = |upper: bool| loop { next += 1; if ends(0, next) && ends(1, next) == upper { return format!("{next:07}") } };
    let keys = [find(false), find(true), find(true), find(false), find(false)];
    let mut db = Canon::open(dir("boundary").join("db")).unwrap();
    db.commit(keys.iter().map(|k| put(k, "v"))).unwrap();
    let root = db.root().unwrap();
    assert!(db.check(root).unwrap());
    db.commit([(keys[1].clone().into_bytes(), None)]).unwrap(); // without `a`, `b` comes second and must close
    let root = db.root().unwrap();
    assert!(db.check(root).unwrap());
}

#[test]
fn opens_files_of_the_previous_version() {
    // 0.2 is the same without fold frames: what a plain log of commits holds
    let p = dir("previous").join("db");
    Canon::open(&p).unwrap().commit([put("a", "1")]).unwrap();
    let mut b = std::fs::read(&p).unwrap();
    b[..8].copy_from_slice(b"CANON02\n");
    std::fs::write(&p, &b).unwrap();
    let mut db = Canon::open(&p).unwrap();
    assert_eq!(db.get(b"a").unwrap().unwrap(), b"1");
    db.root().unwrap();
    assert!(std::fs::read(&p).unwrap().starts_with(b"CANON03\n"));
}

#[test]
fn bulk_load_replaces_logged_edits() {
    let p = dir("bulk").join("db");
    let mut db = Canon::open(&p).unwrap();
    db.commit([put("a", "logged"), put("b", "logged"), put("c", "logged")]).unwrap();
    let mut rows: Vec<Change> = (0..20).map(|i| (format!("x{i}").into_bytes(), Some(vec![i; 1 << 20]))).collect();
    rows.extend([put("a", "first"), put("a", "bulk"), (b"b".to_vec(), None)]);
    db.commit(rows).unwrap();
    for _ in 0..2 {
        assert_eq!([&b"a"[..], b"b", b"c"].map(|k| db.get(k).unwrap()), [Some(b"bulk".to_vec()), None, Some(b"logged".to_vec())]);
        assert_eq!(db.get(b"x7").unwrap().unwrap(), vec![7; 1 << 20]);
        drop(db);
        db = Canon::open(&p).unwrap();
    }
}

#[test]
fn history_can_be_kept_again_during_a_cleanup() {
    let d = dir("again");
    let mut db = Canon::open(d.join("db")).unwrap();
    (db.keep_history, db.fold_at) = (false, 200_000);
    let mut r = Rng(3);
    while !d.join("db.compact").exists() {
        db.commit((0..20).map(|_| (format!("k{:05}", r.below(9000)).into_bytes(), Some(vec![1; 200])))).unwrap();
    }
    db.keep_history = true;
    let old = db.snapshot();
    for i in 0..3000 { db.commit((0..20).map(|_| (format!("k{:05}", r.below(9000)).into_bytes(), Some(vec![i as u8; 200])))).unwrap() }
    assert!(!d.join("db.compact").exists() && db.snapshot() != old);
    assert!(db.check(old).unwrap());
}

fn range(db: &canon::Reader, lo: &[u8], hi: Option<&[u8]>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut got = vec![];
    db.range(lo, hi, &mut |k, v| got.push((k.to_vec(), v.to_vec()))).unwrap();
    assert!(got.windows(2).all(|w| w[0].0 < w[1].0), "out of order");
    got
}

#[test]
fn readers_see_whole_commits_while_one_thread_writes() {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    let d = dir("threads");
    let p = d.join("db");
    let mut db = Canon::open(&p).unwrap();
    (db.keep_history, db.fold_at, db.checkpoint_at) = (false, 150_000, 5000);
    // commit number i sets the keys a000.. to i and moves a block of other keys, so a torn view shows at once
    let commit = |i: u64| -> Vec<Change> {
        let n = if i % 10 == 0 { 700 } else { 30 };
        let mut c: Vec<Change> = (0..30).map(|k| (format!("a{k:03}").into_bytes(), Some(i.to_be_bytes().to_vec()))).collect();
        c.extend((0..n).map(|k| (format!("b{:05}", (i * 131 + k * 7) % 9000).into_bytes(), (k % 5 > 0).then(|| vec![i as u8; 90]))));
        c.push((format!("m{:09}", i).into_bytes(), Some(b"here".to_vec())));
        c.push((format!("m{:09}", i.wrapping_sub(1) % 1_000_000_000).into_bytes(), None));
        if i % 1500 == 700 { c.extend((0..18).map(|k| (format!("x{k}").into_bytes(), Some(vec![i as u8; 1 << 20])))) } // straight into the tree
        c
    };
    db.commit(commit(1)).unwrap();
    let (started, done, stop) = (AtomicU64::new(1), AtomicU64::new(1), AtomicU64::new(0));
    let (mut swaps, mut size) = (0, 0);
    let number = |v: &[u8]| u64::from_be_bytes(v.try_into().unwrap());
    std::thread::scope(|s| {
        let mut threads = vec![];
        for t in 0..4u64 {
            let (reader, started, done, stop) = (if t % 2 == 0 { db.reader() } else { db.reader().clone() }, &started, &done, &stop);
            threads.push(s.spawn(move || {
                reader.cache_bytes.set([64 << 20, 300_000, 20_000, 0][t as usize]);
                let (mut r, mut last, mut reads, mut held) = (Rng(t + 1), 0, 0u64, None::<([u8; 32], Vec<_>)>);
                while stop.load(SeqCst) == 0 {
                    reads += 1;
                    // a snapshot stays readable until this reader looks at the present again, even across cleanups
                    if let Some((root, was)) = held.take() {
                        let mut now = vec![];
                        reader.scan(root, b"a", Some(b"n"), &mut |k, v| now.push((k.to_vec(), v.to_vec()))).unwrap();
                        assert!(now == was, "a held snapshot changed");
                    }
                    let (before, seen) = (done.load(SeqCst), match r.below(3) {
                        0 => number(&reader.get(format!("a{:03}", r.below(30)).as_bytes()).unwrap().unwrap()),
                        1 => {
                            let got = range(&reader, b"a", Some(b"n"));
                            let i = number(&got[0].1);
                            assert!(got.iter().filter(|e| e.0[0] == b'a').count() == 30 && got[..30].iter().all(|e| number(&e.1) == i), "torn commit");
                            let marks: Vec<_> = got.iter().filter(|e| e.0[0] == b'm').collect();
                            assert!(marks.len() == 1 && marks[0].0 == format!("m{i:09}").into_bytes(), "torn commit {i}: {}", marks.len());
                            i
                        }
                        _ => {
                            let root = reader.snapshot();
                            let mut was = vec![];
                            reader.scan(root, b"a", Some(b"n"), &mut |k, v| was.push((k.to_vec(), v.to_vec()))).unwrap();
                            if r.below(20) == 0 { assert!(reader.check(root).unwrap()) }
                            if was.len() > 30 { let i = number(&was[0].1); assert!(was[..30].iter().all(|e| number(&e.1) == i), "torn snapshot") }
                            held = Some((root, was));
                            continue;
                        }
                    });
                    assert!(seen >= last && seen >= before, "went back in time: {seen}, after {last} and {before}");
                    assert!(seen <= started.load(SeqCst));
                    last = seen;
                }
                reads
            }));
        }
        for i in 2..6000 {
            started.store(i, SeqCst);
            db.commit(commit(i)).unwrap();
            done.store(i, SeqCst);
            assert_eq!(number(&db.get(b"a007").unwrap().unwrap()), i);
            if i % 900 == 0 { db.root().unwrap(); }
            let now = std::fs::metadata(&p).unwrap().len();
            if now < size { swaps += 1 }
            size = now;
            if threads.iter().any(|t| t.is_finished()) { break } // one failed: say why below
        }
        stop.store(1, SeqCst);
        for t in threads { assert!(t.join().unwrap() > 100, "a reader hardly ran") }
    });
    assert!(swaps > 3, "only {swaps} cleanups");
}

#[test]
fn a_reader_outlives_the_writer() {
    fn moves<T: Send>(t: T) -> T { t }
    let p = dir("outlives").join("db");
    let mut db = moves(Canon::open(&p).unwrap());
    db.commit([put("a", "1"), put("b", "2")]).unwrap();
    db.root().unwrap();
    db.commit([put("b", "3")]).unwrap();
    let reader = moves(db.reader());
    drop(db);
    let mut db = Canon::open(&p).unwrap(); // the lock is free again
    db.commit([put("a", "9")]).unwrap();
    db.compact(&[]).unwrap();
    drop(db);
    assert_eq!(range(&reader, &[], None), [(b"a".to_vec(), b"1".to_vec()), (b"b".to_vec(), b"3".to_vec())]);
}

#[test]
fn a_commit_is_seen_only_once_it_is_in_the_file() {
    let d = dir("durable");
    let p = d.join("db");
    let mut db = Canon::open(&p).unwrap();
    db.commit([put("n", "0")]).unwrap();
    let reader = db.reader();
    std::thread::scope(|s| {
        let (p, d) = (&p, &d);
        let watch = s.spawn(move || {
            let mut last = b"0".to_vec();
            while last != b"8" {
                let i = loop { // the next one it catches: on a slow machine it may miss some
                    let now = reader.get(b"n").unwrap().unwrap();
                    if now != last { break now }
                };
                let len = std::fs::metadata(p).unwrap().len(); // what a crash at this moment would leave
                let copy = d.join("copy");
                std::fs::copy(p, &copy).unwrap();
                std::fs::OpenOptions::new().write(true).open(&copy).unwrap().set_len(len).unwrap();
                let saved = Canon::open(&copy).unwrap().get(b"n").unwrap().unwrap();
                assert!(saved >= i, "saw {i:?} before it was in the file");
                last = i;
                std::fs::remove_file(copy).unwrap();
            }
        });
        for i in 1..=8 {
            // big enough to take a while; every other one goes straight into the tree
            let mut c: Vec<Change> = (0..if i % 2 == 0 { 18 } else { 3 }).map(|k| (format!("x{k}").into_bytes(), Some(vec![i as u8; 1 << 20]))).collect();
            c.push(put("n", &i.to_string()));
            db.commit(c).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(150));
            if watch.is_finished() { break }
        }
        watch.join().unwrap();
    });
}

#[test]
fn a_backup_in_progress_is_not_cut_short() {
    use std::io::Read;
    let p = dir("backup").join("db");
    let mut db = Canon::open(&p).unwrap();
    db.commit((0..3000).map(|i| put(&format!("k{i}"), "value"))).unwrap();
    db.root().unwrap();
    let was = std::fs::read(&p).unwrap();
    let mut backup = std::fs::File::open(&p).unwrap();
    db.compact(&[]).unwrap(); // replaces the file that `backup` is about to read
    std::thread::sleep(std::time::Duration::from_millis(200));
    let mut got = vec![];
    backup.read_to_end(&mut got).unwrap();
    assert!(got == was);
}
