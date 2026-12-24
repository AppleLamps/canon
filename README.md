# Canon

An embedded key-value database in which equal data always has an equal hash.

Two Canon databases with the same contents have the same 32-byte root hash, whatever order the writes arrived in and whichever implementation wrote them. That makes it cheap to check that two copies match, find what differs, sync only the missing parts, and prove that a key is or isn't there.

**Status: draft.** The file format is version 0.3 and may still change. Keep backups of anything you store in it.

## Use it

```toml
[dependencies]
canon = { git = "https://github.com/AppleLamps/canon" }
```

```rust
use canon::Canon;

fn main() -> std::io::Result<()> {
    let mut db = Canon::open("my.db")?;

    // One atomic commit, on disk when it returns. `None` deletes a key.
    db.commit([
        (b"apple".to_vec(), Some(b"red".to_vec())),
        (b"lemon".to_vec(), Some(b"yellow".to_vec())),
    ])?;

    // Read from other threads while this one writes: one reader per thread.
    let reader = db.reader();
    let other = std::thread::spawn(move || reader.get(b"apple"));
    db.commit([(b"apple".to_vec(), Some(b"green".to_vec()))])?;
    println!("{:?}", other.join().unwrap()?);

    // The hash of the contents, and a proof anyone can check against it.
    let root = db.root()?;
    let proof = db.prove(root, b"lemon")?;
    assert_eq!(canon::verify(root, b"lemon", &proof)?, Some(b"yellow".to_vec()));

    // Old versions stay readable, and two of them can be compared.
    db.commit([(b"lemon".to_vec(), None)])?;
    let newer = db.root()?;
    println!("{} key changed", db.diff(root, newer)?.len());
    Ok(())
}
```

| Call | What it does |
|---|---|
| `commit` | Applies a batch, all or nothing, and syncs it to disk |
| `get`, `range` | Read the current contents |
| `reader` | A handle for reading from another thread |
| `root` | Hash of the current contents. Can take seconds after heavy writes |
| `snapshot` | The last finished version, at once |
| `get_at`, `scan`, `diff`, `prove`, `check` | Work on any version, by its hash |
| `pull`, `merge` | Fetch a version from a peer; three-way merge |
| `compact` | Shrink the file, keeping the versions you list |

Every version is kept by default, so the file grows. Set `db.keep_history = false` to drop old versions as you go.

## Speed

One thread reading random keys while another commits 100 rows at a time without a pause. 1 million rows of 116 bytes, every commit synced to disk.

| Engine | Reads/s | Rows written/s | 99.9% of reads within | Slowest commit |
|---|---|---|---|---|
| Canon | 196k | 192k | 120 µs | 36 ms |
| LMDB | 525k | 24k | 30 µs | 20 ms |
| redb | 332k | 21k | 40 µs | 12 ms |
| fjall | 120k | 154k | 77 µs | 93 ms |
| SQLite | 213k | 35k | 79 µs | 24 ms |

These come from a single run on a 2-core cloud machine whose disk syncs are faster than most real hardware, so treat them as provisional. To run it yourself:

```
cd bench
cargo run --release -- 1000000 mixed
```

`latency` and `churn` in place of `mixed` measure commit times and file growth.

## Limits

- One process at a time. Threads inside it can share the database.
- One writer. Any number of readers.
- LMDB is the better choice for work that is mostly reading.
- Keys up to 4 KB, values up to 1 MB.
- Compaction needs free disk space for a second copy of the live data.
- Tested on Linux, and as a Windows program under Wine. Real Windows and macOS are untested.
- Damage to the newest commit can look like an interrupted write: that commit is dropped, and its bytes are saved to a `.torn` file. When the Rust engine's `.idx` file covers that commit, as it does after a clean close, only damage to the commit's last 32 bytes is mistaken this way.

## What is here

| Path | |
|---|---|
| [`SPEC.md`](SPEC.md) | The standard: node encoding, tree shape, file layout, test vectors |
| [`rust/`](rust) | The engine. No `unsafe`, one dependency (`sha2`) |
| [`canon.py`](canon.py) | A small reference implementation in Python |
| [`conform.mjs`](conform.mjs) | The root hash computed separately in JavaScript |
| [`test_canon.py`](test_canon.py) | Checks that all three agree, and kills the writer at random moments |
| [`bench/`](bench) | The comparison with LMDB, redb, fjall and SQLite |

Run the tests with `cargo test --release` in `rust/`, and `python3 test_canon.py` (needs Python 3, Node.js and Cargo).

## Related work

The tree is a history-independent, content-defined Merkle tree, an idea that Noms, Dolt, IPLD's prolly trees and AT Protocol's Merkle search tree also build on. Canon's aim is a specification small enough to implement exactly, with an engine fast enough to use.
