# Canon 0.3 (draft)

An ordered map from bytes to bytes, stored so that **the same contents always produce the same 32-byte root hash**, in any implementation, whatever order the writes arrived in.

Integers are unsigned big-endian. `H` is SHA-256. Keys are 0..4096 bytes, compared as unsigned bytes. Values are 0..1048576 bytes.

## 1. Node

    level:u8  count:u32  count × ( klen:u16  key  vlen:u32  value )

Entries are sorted by key, without duplicates. Level 0 values are user values. At level L > 0 each value is the hash of a level L-1 node and its key is that node's last key. A node's id is `H(node bytes)`.

## 2. Shape (normative)

To split a level, append its entries in key order to a chunk. After appending an entry, close the chunk if:

1. it holds 256 entries; or else
2. (L = 0, or it holds at least 2 entries) and the first byte of `H(u8(L) || key)` is less than 8.

The last chunk closes at the end of the level. Each chunk is one node. Build levels upward until a level has exactly one node: that is the root. The empty map is the single node `00 00000000`.

## 3. File

    "CANON03\n"  transaction*
    transaction = (node_frame | edit_frame | fold_frame)*  commit_frame
    node_frame  = 'N'  len:u32  node
    edit_frame  = 'W'  len:u32  ( klen:u16  key  vlen:u32  value )*     vlen = 2^32-1 deletes (no value bytes)
    fold_frame  = 'F'  32:u32   base[32]                                at most one per transaction
    commit_frame= 'C'  96:u32  root[32]  parent[32]  digest[32]

`parent` is the previous commit's digest (32 zero bytes for the first). `digest = H(for each frame: type || H(payload), then root || parent)`.

The contents are the tree at `root` plus the edits logged since. Which edits are "since" is fixed by two rules:

1. A transaction with a fold frame says that `root` includes the edits of every commit up to and including the one whose digest is `base` (32 zero bytes: none). The edits of later commits still apply on top.
2. A transaction without one, whose `root` differs from its parent's, includes the edits of every earlier commit.

In both cases the edits in the transaction itself come on top of `root`. So a writer can commit a small change by logging it, and bring the tree up to date later, in steps: transactions may carry new nodes ahead of the root that needs them, while other edits go on being logged.

Zero bytes after the last transaction are free space. A node already in the file need not be written again. A writer appends a transaction and then fsyncs; it is committed only when complete and valid. A reader ignores an incomplete final transaction and keeps a copy of any bytes it removes. It must report, never discard, a bad commit that has nonzero data after it, or a file ending in a commit frame whose parent is not the last good digest.

A file of at most 8 bytes, each either zero or the same as in "CANON03\n", is one whose creation was interrupted: it is empty, and the header is written again.

A file that starts with "CANON02\n" is the same without fold frames. A writer that adds one must first change the first 8 bytes.

To drop old versions, a writer may replace the file with a new one that holds only the snapshots it keeps, one transaction each, the current one last, followed by any logged edits that it does not include. This starts a new `parent` chain; root hashes do not change. The new file must be complete and fsynced before it takes the old one's name.

An implementation may keep a private index beside the file so that opening need not read all of it (the Rust engine writes `<file>.idx`). It must hold nothing that a full read cannot rebuild, and must be ignored unless the file still has the same commit digest at the same position.

The hash is the standard. The file layout is one way to hold it: other layouts that keep sections 1 and 2 still interoperate.

## 4. Proofs

A proof for key k is the list of node bytes from the root toward k, following at each level the first entry whose key is >= k. It ends at a leaf (present or absent), or at a node whose every key is < k (absent). A verifier checks each node's hash, starting from the trusted root, and rejects a proof that stops early or has anything after its last node.

## 5. Sync

Nodes are fetched by hash. Before accepting a root, a receiver checks every new node's hash, order, level, separator keys, key and value sizes, and section 2 boundaries.

## 6. Conformance

An implementation conforms if it reproduces these roots. Keys are ASCII `k%06d`, values ASCII `v%d`, i from 0 to n-1.

| n | root |
|---|---|
| 0 | `8855508aade16ec573d21e6a485dfd0a7624085c1a14b5ecdd6485de0c6839a4` |
| 1 | `1cc2ddb15201f8ed8167ec98ae09f9af19efe9da4f4c15562400d764cab44757` |
| 1000 | `6519592e50deed44d6fbfeab3a2db2f870382d6b835ccb182e774bd8a587c67f` |
| 100000 | `23a7bc1e2bb25b0b71a63692f55960b5ba0ebbf4a0f6c58f29348cd2c1e7d1b6` |
