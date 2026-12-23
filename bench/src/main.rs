// Same data, same operations, every engine syncing to disk on every commit.
use std::path::Path;
use std::time::Instant;
type Kv = (Vec<u8>, Vec<u8>);

trait Store {
    fn write(&mut self, rows: &[Kv]);           // one atomic, durable commit
    fn finish(&mut self) {}                     // any work the engine deferred
    fn read(&mut self, keys: &[&[u8]]) -> usize;
    fn scan(&mut self) -> usize;
    /// Reads one key as of now, from another thread.
    fn reader(&self) -> Box<dyn FnMut(&[u8]) -> bool + Send>;
}

struct Canon(canon::Canon);
impl Store for Canon {
    fn write(&mut self, rows: &[Kv]) { self.0.commit(rows.iter().map(|(k, v)| (k.clone(), Some(v.clone())))).unwrap() }
    fn finish(&mut self) { self.0.root().unwrap(); }
    fn read(&mut self, keys: &[&[u8]]) -> usize { keys.iter().filter(|k| self.0.get(k).unwrap().is_some()).count() }
    fn scan(&mut self) -> usize { let root = self.0.root().unwrap(); let mut n = 0; self.0.scan(root, &[], None, &mut |_, _| n += 1).unwrap(); n }
    fn reader(&self) -> Box<dyn FnMut(&[u8]) -> bool + Send> { let r = self.0.reader(); Box::new(move |k| r.get(k).unwrap().is_some()) }
}

struct Sqlite(rusqlite::Connection);
impl Store for Sqlite {
    fn write(&mut self, rows: &[Kv]) {
        let t = self.0.unchecked_transaction().unwrap();
        { let mut s = t.prepare_cached("insert or replace into t values(?1,?2)").unwrap(); for (k, v) in rows { s.execute((k, v)).unwrap(); } }
        t.commit().unwrap();
    }
    fn read(&mut self, keys: &[&[u8]]) -> usize {
        let mut s = self.0.prepare_cached("select v from t where k=?1").unwrap();
        keys.iter().filter(|k| s.query_row([**k], |r| r.get::<_, Vec<u8>>(0)).is_ok()).count()
    }
    fn scan(&mut self) -> usize {
        let mut s = self.0.prepare("select k,v from t").unwrap();
        let mut rows = s.query([]).unwrap();
        let mut n = 0;
        while let Some(r) = rows.next().unwrap() { r.get_ref(1).unwrap(); n += 1 }
        n
    }
    fn reader(&self) -> Box<dyn FnMut(&[u8]) -> bool + Send> {
        let c = rusqlite::Connection::open(self.0.path().unwrap()).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        Box::new(move |k| c.prepare_cached("select v from t where k=?1").unwrap().query_row([k], |r| r.get::<_, Vec<u8>>(0)).is_ok())
    }
}

use heed::types::Bytes;
struct Lmdb(heed::Env, heed::Database<Bytes, Bytes>);
impl Store for Lmdb {
    fn write(&mut self, rows: &[Kv]) { let mut w = self.0.write_txn().unwrap(); for (k, v) in rows { self.1.put(&mut w, k, v).unwrap(); } w.commit().unwrap() }
    fn read(&mut self, keys: &[&[u8]]) -> usize { let r = self.0.read_txn().unwrap(); keys.iter().filter(|k| self.1.get(&r, k).unwrap().map(|v| v.to_vec()).is_some()).count() }
    fn scan(&mut self) -> usize { let r = self.0.read_txn().unwrap(); self.1.iter(&r).unwrap().count() }
    fn reader(&self) -> Box<dyn FnMut(&[u8]) -> bool + Send> {
        let (env, db) = (self.0.clone(), self.1);
        Box::new(move |k| { let r = env.read_txn().unwrap(); let v = db.get(&r, k).unwrap().map(|v| v.to_vec()); v.is_some() })
    }
}

use redb::{ReadableDatabase, ReadableTable};
const T: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("t");
struct Redb(std::sync::Arc<redb::Database>);
impl Store for Redb {
    fn write(&mut self, rows: &[Kv]) {
        let w = self.0.begin_write().unwrap();
        { let mut t = w.open_table(T).unwrap(); for (k, v) in rows { t.insert(k.as_slice(), v.as_slice()).unwrap(); } }
        w.commit().unwrap()
    }
    fn read(&mut self, keys: &[&[u8]]) -> usize {
        let t = self.0.begin_read().unwrap().open_table(T).unwrap();
        keys.iter().filter(|k| t.get(**k).unwrap().map(|v| v.value().to_vec()).is_some()).count()
    }
    fn scan(&mut self) -> usize { self.0.begin_read().unwrap().open_table(T).unwrap().iter().unwrap().count() }
    fn reader(&self) -> Box<dyn FnMut(&[u8]) -> bool + Send> {
        let db = self.0.clone();
        Box::new(move |k| db.begin_read().unwrap().open_table(T).unwrap().get(k).unwrap().map(|v| v.value().to_vec()).is_some())
    }
}

use fjall::PersistMode::SyncData;
struct Fjall(fjall::Database, fjall::Keyspace);
impl Store for Fjall {
    fn write(&mut self, rows: &[Kv]) {
        let mut b = self.0.batch().durability(Some(SyncData));
        for (k, v) in rows { b.insert(&self.1, k.as_slice(), v.as_slice()); }
        b.commit().unwrap()
    }
    fn read(&mut self, keys: &[&[u8]]) -> usize { keys.iter().filter(|k| self.1.get(k).unwrap().map(|v| v.to_vec()).is_some()).count() }
    fn scan(&mut self) -> usize { self.1.iter().map(|g| g.into_inner().unwrap()).count() }
    fn reader(&self) -> Box<dyn FnMut(&[u8]) -> bool + Send> { let t = self.1.clone(); Box::new(move |k| t.get(k).unwrap().map(|v| v.to_vec()).is_some()) }
}

fn open(name: &str, d: &Path) -> Box<dyn Store> {
    match name {
        "canon" => Box::new(Canon(canon::Canon::open(d.join("db")).unwrap())),
        "canon-trim" => { // drops old versions as it goes
            let mut db = canon::Canon::open(d.join("db")).unwrap();
            db.keep_history = false;
            Box::new(Canon(db))
        }
        "sqlite" => {
            let c = rusqlite::Connection::open(d.join("db")).unwrap();
            c.execute_batch("pragma journal_mode=wal; pragma synchronous=full; create table if not exists t(k blob primary key, v blob) without rowid").unwrap();
            Box::new(Sqlite(c))
        }
        "lmdb" => {
            let env = unsafe { heed::EnvOpenOptions::new().map_size(4 << 30).open(d).unwrap() };
            let mut w = env.write_txn().unwrap();
            let db = env.create_database(&mut w, None).unwrap();
            w.commit().unwrap();
            Box::new(Lmdb(env, db))
        }
        "redb" => Box::new(Redb(std::sync::Arc::new(redb::Database::create(d.join("db")).unwrap()))),
        "fjall" => {
            let db = fjall::Database::builder(d).open().unwrap();
            let ks = db.keyspace("t", fjall::KeyspaceCreateOptions::default).unwrap();
            Box::new(Fjall(db, ks))
        }
        _ => panic!(),
    }
}

fn disk(p: &Path) -> u64 {
    #[cfg(unix)]
    let size = |m: &std::fs::Metadata| std::os::unix::fs::MetadataExt::blocks(m) * 512;
    #[cfg(not(unix))]
    let size = |m: &std::fs::Metadata| m.len();
    std::fs::read_dir(p).unwrap().map(|e| { let e = e.unwrap(); let m = e.metadata().unwrap(); if m.is_dir() { disk(&e.path()) } else { size(&m) } }).sum()
}
fn secs(f: impl FnOnce()) -> f64 { let t = Instant::now(); f(); t.elapsed().as_secs_f64() }

fn main() {
    let n: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    let mut x = 1u64;
    let mut rnd = move || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
    let mode = std::env::args().nth(2);
    let random = matches!(mode.as_deref(), None | Some("mixed")); // other modes: ordered keys with a long shared prefix
    let mut rows: Vec<Kv> = (0..n).map(|i| {
        let k = if random { (0..2).flat_map(|_| rnd().to_be_bytes()).collect() } else { format!("user:account:{i:012}").into_bytes() };
        (k, vec![rnd() as u8; 100])
    }).collect();
    rows.sort();
    let pick: Vec<usize> = (0..300_000).map(|_| rnd() as usize % n).collect();
    let fresh: Vec<Kv> = pick.iter().map(|&i| (rows[i].0.clone(), vec![rnd() as u8; 100])).collect();
    let keys: Vec<&[u8]> = pick[..100_000].iter().map(|&i| rows[i].0.as_slice()).collect();

    if std::env::args().nth(2).as_deref() == Some("churn") { return churn(&rows, &mut rnd) }
    if std::env::args().nth(2).as_deref() == Some("latency") { return latency(&rows, &mut rnd) }
    if mode.as_deref().is_some_and(|m| m.starts_with("mixed")) { return mixed(&rows, &mut rnd) }
    println!("engine,load_s,read100k_s,reread_s,scan_s,commit_single_ms,commit100_ms,deferred_s,sustained_krows_s,disk_MB,close_ms,reopen_ms,crash_reopen_ms,reopened_read_s");
    for name in ["canon", "canon-trim", "lmdb", "redb", "fjall", "sqlite"] {
        let d = std::env::temp_dir().join(format!("bench-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut s = open(name, &d);
        let load = secs(|| { s.write(&rows); s.finish() });
        assert_eq!(s.read(&keys[..1000]), 1000);
        let read = secs(|| assert_eq!(s.read(&keys), keys.len()));
        let reread = secs(|| assert_eq!(s.read(&keys), keys.len()));
        let scan = secs(|| assert_eq!(s.scan(), n));
        let single = secs(|| for r in fresh[..2000].chunks(1) { s.write(r) }) / 2000.0 * 1e3;
        let hundred = secs(|| for r in fresh[2000..202_000].chunks(100) { s.write(r) });
        // what a crash right now would leave behind
        let c = std::env::temp_dir().join(format!("bench-{name}-crash"));
        let _ = std::fs::remove_dir_all(&c);
        // Windows will not let a copy read locked files, so this column is skipped there
        if cfg!(unix) { assert!(std::process::Command::new("cp").arg("-r").args([&d, &c]).status().unwrap().success()) }
        let deferred = secs(|| s.finish());
        let sustained = 202_000.0 / (single * 2.0 + hundred + deferred) / 1e3;
        let used = disk(&d) as f64 / 1e6;
        let close = secs(|| drop(s)) * 1e3;
        let again = |d: &Path| { let t = Instant::now(); let mut s = open(name, d); assert_eq!(s.read(&keys[..1]), 1); t.elapsed().as_secs_f64() * 1e3 };
        let (reopen, crash) = (again(&d), if cfg!(unix) { again(&c) } else { f64::NAN });
        let mut s = open(name, &d);
        let reopened = secs(|| assert_eq!(s.read(&keys), keys.len()));
        drop(s);
        for d in [&d, &c] { let _ = std::fs::remove_dir_all(d); }
        println!("{name},{load:.3},{read:.3},{reread:.3},{scan:.3},{single:.3},{:.3},{deferred:.3},{sustained:.0},{used:.0},{close:.1},{reopen:.1},{crash:.1},{reopened:.3}", hundred / 2000.0 * 1e3);
    }
}

/// Load, then overwrite random rows 1000 per commit: does the file keep growing?
fn churn(rows: &[Kv], rnd: &mut dyn FnMut() -> u64) {
    let updates: Vec<Kv> = (0..2_000_000).map(|_| (rows[rnd() as usize % rows.len()].0.clone(), vec![rnd() as u8; 100])).collect();
    println!("engine,disk_MB after load and after each 400k updates,peak_MB,updates_krows_s,slowest_commit_ms");
    for name in ["canon", "canon-trim", "lmdb", "redb", "fjall", "sqlite"] {
        let d = std::env::temp_dir().join(format!("churn-{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut s = open(name, &d);
        s.write(rows);
        s.finish();
        let (mut sizes, mut peak, mut time, mut slowest) = (vec![disk(&d) / 1_000_000], 0, 0.0, 0f64);
        for part in updates.chunks(400_000) {
            for c in part.chunks(1000) {
                let t = secs(|| s.write(c));
                (time, slowest) = (time + t, slowest.max(t));
                peak = peak.max(disk(&d) / 1_000_000);
            }
            time += secs(|| s.finish());
            sizes.push(disk(&d) / 1_000_000);
        }
        println!("{name},{sizes:?},{peak},{:.0},{:.0}", updates.len() as f64 / time / 1e3, slowest * 1e3);
        drop(s);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// How long does one commit take, at worst? Random rows, in commits of several sizes.
fn latency(rows: &[Kv], rnd: &mut dyn FnMut() -> u64) {
    println!("engine,rows_per_commit,median_ms,p99_ms,p99.9_ms,slowest_ms,krows_s");
    for (size, count) in [(1, 600_000), (100, 1_500_000), (1000, 1_500_000), (10_000, 1_500_000)] {
        for name in ["canon", "canon-trim", "lmdb", "redb", "fjall", "sqlite"] {
            // a third argument picks engines: `bench 5000000 latency canon,lmdb`
            if std::env::args().nth(3).is_some_and(|only| !only.split(',').any(|o| o == name)) { continue }
            let count = if name.starts_with("canon") || name == "fjall" { count } else { count / 5 };
            let d = std::env::temp_dir().join(format!("latency-{name}"));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let mut s = open(name, &d);
            s.write(rows);
            s.finish();
            let mut times: Vec<f64> = (0..count / size).map(|_| {
                let batch: Vec<Kv> = (0..size).map(|_| (rows[rnd() as usize % rows.len()].0.clone(), vec![rnd() as u8; 100])).collect();
                secs(|| s.write(&batch)) * 1e3
            }).collect();
            let total: f64 = times.iter().sum();
            times.sort_by(|a, b| a.total_cmp(b));
            let at = |p: f64| times[((times.len() - 1) as f64 * p) as usize];
            println!("{name},{size},{:.3},{:.2},{:.1},{:.0},{:.0}", at(0.5), at(0.99), at(0.999), at(1.0), count as f64 / total);
            drop(s);
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}

/// Random reads, first alone and then while another thread commits 100 random rows at a time without a pause.
fn mixed(rows: &[Kv], rnd: &mut dyn FnMut() -> u64) {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    println!("engine,readers,reads_per_s_alone,reads_per_s_while_writing,median_us,p99_us,p99.9_us,slowest_ms,krows_written_per_s,slowest_commit_ms");
    for readers in [1, 4] {
        for name in ["canon", "canon-trim", "lmdb", "redb", "fjall", "sqlite"] {
            if std::env::args().nth(3).is_some_and(|only| !only.split(',').any(|o| o == name)) { continue }
            let d = std::env::temp_dir().join(format!("mixed-{name}"));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let mut s = open(name, &d);
            s.write(rows);
            s.finish();
            let mut run = |writing: bool, seconds: f64| {
                let stop = AtomicBool::new(false);
                std::thread::scope(|scope| {
                    let threads: Vec<_> = (0..readers).map(|_| {
                        let (mut read, stop, mut x) = (s.reader(), &stop, rnd() | 1);
                        scope.spawn(move || {
                            let mut times = vec![];
                            while !stop.load(Relaxed) {
                                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                                let k = &rows[x as usize % rows.len()].0;
                                let t = Instant::now();
                                assert!(read(k));
                                times.push(t.elapsed().as_nanos() as f32 / 1e3);
                            }
                            times
                        })
                    }).collect();
                    let (start, mut written, mut slowest) = (Instant::now(), 0, 0f64);
                    while start.elapsed().as_secs_f64() < seconds {
                        if !writing { std::thread::sleep(std::time::Duration::from_millis(50)); continue }
                        let batch: Vec<Kv> = (0..100).map(|_| (rows[rnd() as usize % rows.len()].0.clone(), vec![rnd() as u8; 100])).collect();
                        slowest = slowest.max(secs(|| s.write(&batch)));
                        written += 100;
                    }
                    let took = start.elapsed().as_secs_f64();
                    stop.store(true, Relaxed);
                    let mut times: Vec<f32> = threads.into_iter().flat_map(|t| t.join().unwrap()).collect();
                    times.sort_by(|a, b| a.total_cmp(b));
                    (times.len() as f64 / took, times, written as f64 / took / 1e3, slowest * 1e3)
                })
            };
            run(false, 2.0);
            let alone = run(false, 2.0).0;
            let (reads, times, written, slowest) = run(true, 10.0);
            let at = |p: f64| times[((times.len() - 1) as f64 * p) as usize];
            println!("{name},{readers},{alone:.0},{reads:.0},{:.1},{:.1},{:.0},{:.1},{written:.0},{slowest:.0}", at(0.5), at(0.99), at(0.999), at(1.0) / 1e3);
            drop(s);
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}
