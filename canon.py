"""Canon: an ordered key-value database where equal data always has an equal hash. See SPEC.md."""
import os, struct
from bisect import bisect_left, bisect_right
from functools import lru_cache
from hashlib import sha256
try:
    import fcntl
    def _lock(f): fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
except ImportError:  # Windows
    import msvcrt
    def _lock(f): msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)

MAGIC, ZERO = b"CANON03\n", bytes(32)
MAX_KEY, MAX_VALUE, MAX_ENTRIES = 4096, 1 << 20, 256

def H(b): return sha256(b).digest()

def encode(level, entries):
    return struct.pack(">BI", level, len(entries)) + b"".join(
        struct.pack(">H", len(k)) + k + struct.pack(">I", len(v)) + v for k, v in entries)

def decode(raw):
    (level, count), p, keys, vals = struct.unpack_from(">BI", raw), 5, [], []
    for _ in range(count):
        n, = struct.unpack_from(">H", raw, p); keys.append(raw[p+2:p+2+n]); p += 2 + n
        n, = struct.unpack_from(">I", raw, p); vals.append(raw[p+4:p+4+n]); p += 4 + n
    if p != len(raw): raise ValueError("malformed node")
    return level, keys, vals

EMPTY = H(encode(0, []))

def closes(level, count, key):
    """The one rule that fixes the tree's shape: does a chunk of `count` entries end at `key`?"""
    if count >= MAX_ENTRIES: return True
    if level and count < 2: return False
    return H(bytes([level]) + key)[0] < 8                   # 1 in 32

def chunks(level, entries):
    cur = []
    for e in entries:
        cur.append(e)
        if closes(level, len(cur), e[0]): yield cur; cur = []
    if cur: yield cur

def build(entries, put=lambda raw: H(raw), level=0):
    """Root hash of a whole level of entries, building upward until one node remains."""
    while entries:
        entries = [(c[-1][0], put(encode(level, c))) for c in chunks(level, entries)]
        if len(entries) == 1: return entries[0][1]
        level += 1
    return EMPTY

def edits_of(body):
    """Decode a W frame into {key: value or None}."""
    p = 0
    while p < len(body):
        n, = struct.unpack_from(">H", body, p); key = body[p+2:p+2+n]; p += 2 + n
        n, = struct.unpack_from(">I", body, p); p += 4
        if n == 0xFFFFFFFF: yield key, None
        else: yield key, body[p:p+n]; p += n

def verify(root, key, proof):
    """Check a proof against a trusted root. Returns the value, or None if the key is absent."""
    want = root
    for n, raw in enumerate(proof, 1):
        if H(raw) != want: raise ValueError("bad proof")
        level, keys, vals = decode(raw)
        i = bisect_left(keys, key)
        if not level or i == len(keys):
            if n < len(proof): raise ValueError("proof goes on after its end")
            return vals[i] if i < len(keys) and keys[i] == key else None
        want = vals[i]
    raise ValueError("incomplete proof")

class Canon:
    def __init__(self, path):
        self._lockfile, self.f = open(path + ".lock", "a+b"), None
        try:
            _lock(self._lockfile); self._open(path)
        except BaseException:
            self.close(); raise

    def _open(self, path):
        self.path, self.index, self.pending = path, {}, {}
        self.commits, self.tip = [], ZERO
        self.node = lru_cache(8192)(lambda h: decode(self.raw(h)))
        new = not os.path.exists(path)
        self.f = open(path, "w+b" if new else "r+b")
        head = self.f.read(len(MAGIC))
        if head != MAGIC:
            # a crash during creation can leave a short header, or zeros where it was not yet written
            torn_creation = os.path.getsize(path) <= len(MAGIC) and all(a in (b, 0) for a, b in zip(head, MAGIC))
            if not torn_creation and head != b"CANON02\n": raise ValueError("not a Canon file")
            self.f.seek(0); self.f.write(MAGIC); self._sync()
            if os.name == "posix":
                d = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY); os.fsync(d); os.close(d)
        self._recover()

    def _sync(self): self.f.flush(); os.fsync(self.f.fileno())

    def _recover(self):
        """Replay the log. Stop at the first incomplete transaction; refuse to drop damaged history."""
        size = os.path.getsize(self.path)
        end = pos = len(MAGIC)
        found, ids, edits, base, tree = {}, b"", [], None, EMPTY
        log = [(ZERO, [])]                   # each commit since the tree was last brought up to date, with its edits
        self.f.seek(pos)
        while pos + 5 <= size:
            frame = self.f.read(5); kind, n = struct.unpack(">cI", frame)
            if kind not in (b"N", b"W", b"F", b"C") or pos + 5 + n > size: break
            body = self.f.read(n)
            if kind == b"N":
                ids += kind + H(body); found[H(body)] = (pos + 5, n)
            elif kind == b"W":
                ids += kind + H(body); edits.append(body)
            elif kind == b"F":
                ids += kind + H(body); base = body
            else:
                if n != 96 or body[32:64] != self.tip or body[64:] != H(ids + body[:64]):
                    if self.f.read().strip(b"\0"): raise ValueError(f"corrupt commit at byte {pos}")
                    break
                self.index.update(found); found, ids = {}, b""
                if base is not None:         # the tree has the edits up to that commit: keep the later ones
                    while log and log[0][0] != base: log.pop(0)
                    if not log: raise ValueError(f"corrupt commit at byte {pos}")
                    log[0] = (base, [])
                elif body[:32] != tree: log = [(self.tip, [])]
                if body[:32] != tree: tree = body[:32]; self.commits.append(tree)
                log.append((body[64:], edits))
                edits, base, self.tip, end = [], None, body[64:], pos + 5 + n
            pos += 5 + n
        self.f.seek(end); tail = self.f.read().rstrip(b"\0")
        if tail:                             # torn tail: keep a copy, then cut it off
            for e in range(max(end + len(tail), end + 101), min(size, end + len(tail) + 32) + 1):
                self.f.seek(e - 101); last = self.f.read(101)
                if last[:5] == b"C\0\0\0\x60" and last[37:69] != self.tip:
                    raise ValueError(f"damaged history at byte {end}")
            with open(self.path + ".torn", "ab") as t: t.write(tail)
        if end < size: self.f.truncate(end); self._sync()
        self.end = end
        late = {k: v for _, edits in log for e in edits for k, v in edits_of(e)}
        if late: self.commit(late)           # fold edits another writer logged but had not folded

    @property
    def root(self): return self.commits[-1] if self.commits else EMPTY

    def raw(self, h):
        if h == EMPTY: return encode(0, [])
        if h in self.pending: return self.pending[h]
        pos, n = self.index[h]
        self.f.seek(pos); raw = self.f.read(n)
        if H(raw) != h: raise ValueError("corrupt node")
        return raw

    def _put(self, raw):
        h = H(raw)
        if h not in self.index: self.pending[h] = raw
        return h

    def _write(self, root):
        """Append one transaction: new nodes, then a commit record, then fsync."""
        out, where, ids = bytearray(), {}, b""
        for h, raw in self.pending.items():
            out += struct.pack(">cI", b"N", len(raw))
            where[h] = (self.end + len(out), len(raw)); out += raw; ids += b"N" + h
        tip = H(ids + root + self.tip)
        out += struct.pack(">cI", b"C", 96) + root + self.tip + tip
        try:
            self.f.seek(self.end); self.f.write(out); self._sync()
        except BaseException:
            self.f.close()                   # state on disk is unknown: reopen to recover
            raise
        self.index.update(where); self.end += len(out); self.tip = tip
        self.commits.append(root)

    def _path(self, root, level, key, after=False):
        """The node at `level` that owns `key` (or follows it), and whether it is the last one."""
        lv, keys, vals = self.node(root)
        last = True
        while lv > level:
            i = min((bisect_right if after else bisect_left)(keys, key), len(keys) - 1)
            last &= i == len(keys) - 1
            lv, keys, vals = self.node(vals[i])
        return keys, vals, last

    def _apply(self, root, level, changes):
        """Rewrite only the nodes touched at one level, then hand the edits to the level above."""
        top, up, i = self.node(root)[0], {}, 0
        def emit(c): up[c[-1][0]] = self._put(encode(level, c))
        while i < len(changes):
            key, after, cur = changes[i][0], False, []
            while True:
                keys, vals, last = self._path(root, level, key, after)
                entries = dict(zip(keys, vals))
                while i < len(changes) and (last or changes[i][0] <= keys[-1]):
                    k, v = changes[i]; i += 1
                    if v is None: entries.pop(k, None)
                    else: entries[k] = v
                if keys: up[keys[-1]] = None
                for k in sorted(entries):
                    cur.append((k, entries[k]))
                    if closes(level, len(cur), k): emit(cur); cur = []
                if last:
                    if cur: emit(cur)
                    break
                if not cur: break            # boundaries line up with the old tree again
                key, after = keys[-1], True
        if level < top: return self._apply(root, level + 1, sorted(up.items()))
        new = sorted((k, h) for k, h in up.items() if h is not None)
        root = new[0][1] if len(new) == 1 else build(new, self._put, level + 1)
        while True:                          # drop single-child roots
            lv, _, vals = self.node(root)
            if not lv or len(vals) > 1: return root
            root = vals[0]

    def commit(self, changes):
        """Atomically apply {key: value}; a value of None deletes. Returns the new root hash."""
        for k, v in changes.items():
            if len(k) > MAX_KEY or (v is not None and len(v) > MAX_VALUE): raise ValueError("too large")
        self.pending = {}
        try:
            root = self._apply(self.root, 0, sorted(changes.items())) if changes else self.root
            if root != self.root: self._write(root)
            return root
        finally:
            self.pending = {}

    def get(self, key, root=None):
        keys, vals, _ = self._path(root or self.root, 0, key)
        i = bisect_left(keys, key)
        return vals[i] if i < len(keys) and keys[i] == key else None

    def scan(self, lo=b"", hi=None, root=None):
        """Yield (key, value) in order for lo <= key < hi."""
        level, keys, vals = self.node(root or self.root)
        for i in range(bisect_left(keys, lo), len(keys)):
            if level:
                yield from self.scan(lo, hi, vals[i])
                if hi is not None and keys[i] >= hi: return
            else:
                if hi is not None and keys[i] >= hi: return
                yield keys[i], vals[i]

    def diff(self, a, b):
        """Yield (key, value_in_a, value_in_b), skipping every shared subtree."""
        A, B = {a}, {b}
        while True:
            A, B = A - B, B - A
            top = max((self.node(h)[0] for h in A | B), default=0)
            if not top: break
            A, B = ({c for h in s for c in (self.node(h)[2] if self.node(h)[0] == top else [h])} for s in (A, B))
        x, y = ({k: v for h in s for k, v in zip(*self.node(h)[1:])} for s in (A, B))
        for k in sorted(x.keys() | y.keys()):
            if x.get(k) != y.get(k): yield k, x.get(k), y.get(k)

    def merge(self, base, theirs, resolve=None):
        """Three-way merge of `theirs` into the current root."""
        ours = {k: v for k, _, v in self.diff(base, self.root)}
        changes = {}
        for k, old, new in self.diff(base, theirs):
            if k in ours and ours[k] != new:
                if resolve is None: raise ValueError(f"conflict on {k!r}")
                new = resolve(k, old, ours[k], new)
            changes[k] = new
        return self.commit(changes)

    def prove(self, key, root=None):
        h, proof = root or self.root, []
        while True:
            raw = self.raw(h); proof.append(raw)
            level, keys, vals = decode(raw)
            i = bisect_left(keys, key)
            if not level or i == len(keys): return proof
            h = vals[i]

    def pull(self, other, root=None):
        """Copy only the nodes we lack from a peer, verify hashes and shape, adopt its root."""
        root = root or other.root
        def need(ok):
            if not ok: raise ValueError("peer sent a bad tree")
        def visit(h, level, lo, hi, last):
            known = h == EMPTY or h in self.index or h in self.pending
            raw = self.raw(h) if known else other.raw(h)
            need(H(raw) == h)
            lv, keys, vals = decode(raw)
            need(keys and lv == level and keys[-1] == (hi if hi is not None else keys[-1]))
            need(last or closes(lv, len(keys), keys[-1]))
            if known:                        # inside is already valid: check only its two edges
                left, right = (lv, keys, vals), (lv, keys, vals)
                while left[0]: left = self.node(left[2][0])
                need(lo is None or left[1][0] > lo)
                while right[0] and not last:
                    right = self.node(right[2][-1]); need(closes(right[0], len(right[1]), right[1][-1]))
                return
            need(all(len(k) <= MAX_KEY for k in keys))
            need(all(len(v) == 32 if lv else len(v) <= MAX_VALUE for v in vals))
            need(all(x < y for x, y in zip(keys, keys[1:])) and (lo is None or keys[0] > lo))
            need(not any(closes(lv, n + 1, k) for n, k in enumerate(keys[:-1])))
            if lv:
                for i, child in enumerate(vals):
                    visit(child, lv - 1, keys[i-1] if i else lo, keys[i], last and i == len(keys) - 1)
            self.pending[h] = raw
        self.pending = {}
        try:
            if root != EMPTY:
                raw = other.raw(root) if root not in self.index else self.raw(root)
                level, keys, _ = decode(raw)
                need(H(raw) == root and (not level or len(keys) > 1))
                visit(root, level, None, None, True)
            if root != self.root: self._write(root)
            return root
        finally:
            self.pending = {}

    def check(self, root=None):
        """True if a tree (for example one from a peer) has the canonical shape."""
        return build(list(self.scan(root=root))) == (root or self.root)

    def close(self):
        if self.f: self.f.close()
        self._lockfile.close()
