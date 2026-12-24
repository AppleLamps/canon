import os, random, shutil, subprocess, sys, tempfile, time
from canon import Canon, EMPTY, build, encode, verify, H

HERE = os.path.dirname(os.path.abspath(__file__))

def vectors(n): return {b"k%06d" % i: b"v%d" % i for i in range(n)}

def refuses(f, *args):
    try: f(*args)
    except ValueError: return
    raise AssertionError("accepted")

def test_random_ops_stay_canonical(d, seed):
    r = random.Random(seed)
    # A small pool forces updates and deletes. "quiet" keys never close a chunk, forcing the 256 cap.
    quiet = [k for k in (b"q%07d" % i for i in range(3000)) if H(b"\0" + k)[0] >= 8][:1500]
    pool = quiet + [r.randbytes(r.randrange(0, 6)) for _ in range(1500)]
    db, model, roots, cases = Canon(f"{d}/r{seed}"), {}, {}, []
    follower = Canon(f"{d}/follow{seed}")
    for step in range(150):
        n = r.choice([1, 1, 2, 5, 40, 700])
        if step % 37 == 36: batch = {k: None for k in model}            # empty it out
        elif r.random() < 0.3: batch = {k: None for k in r.sample(list(model), min(n * 2, len(model)))}
        else: batch = {r.choice(pool): r.randbytes(r.randrange(8)) for _ in range(n)}
        root = db.commit(batch)
        for k, v in batch.items():
            if v is None: model.pop(k, None)
            else: model[k] = v
        assert root == build(sorted(model.items())), ("not canonical", seed, step)
        assert list(db.scan()) == sorted(model.items())
        for k in r.sample(pool, 10):
            assert db.get(k) == model.get(k) == verify(root, k, db.prove(k))
            refuses(verify, root, k, db.prove(k) + [b"more"])
            refuses(verify, root, k, db.prove(k)[:-1])
        lo, hi = sorted(r.sample(pool, 2))
        assert list(db.scan(lo, hi)) == sorted((k, v) for k, v in model.items() if lo <= k < hi)
        if roots:
            old_root, old = r.choice(list(roots.items()))
            want = sorted((k, old.get(k), model.get(k)) for k in old.keys() | model.keys() if old.get(k) != model.get(k))
            assert list(db.diff(old_root, root)) == want
        roots[root] = dict(model)
        if step % 3 == 0:                     # sync forwards, and sometimes to an older snapshot
            follower.pull(db, r.choice(list(roots)) if step % 9 == 0 else root)
            assert list(follower.scan()) == sorted(roots[follower.root].items())
        if step % 10 == 0: cases.append((dict(model), root))
    db.close(); db = Canon(f"{d}/r{seed}")
    assert db.root == root and db.check() and list(db.scan()) == sorted(model.items())
    peer = Canon(f"{d}/peer{seed}"); peer.pull(db)
    assert list(peer.scan()) == sorted(model.items()) and peer.check()
    db.close(); peer.close(); follower.close()
    return cases

def test_merge(d):
    db = Canon(f"{d}/m"); base = db.commit(vectors(5000))
    theirs = db.commit({b"k000001": b"T", b"new": b"T"})
    db.commit({k: None for k, _ in db.scan()}); db.commit(vectors(5000)); assert db.root == base
    db.commit({b"k004000": b"O"})
    db.merge(base, theirs)
    assert (db.get(b"k000001"), db.get(b"new"), db.get(b"k004000")) == (b"T", b"T", b"O")
    db.commit({b"k000001": b"O"})
    try: db.merge(base, theirs); raise AssertionError("missed conflict")
    except ValueError: pass
    db.close()

class Peer:
    def __init__(self, nodes, root): self.nodes, self.root = nodes, root
    def raw(self, h): return self.nodes[h]

def test_hostile_peer(d):
    """Right hashes, wrong shape: pull must refuse and leave the database untouched."""
    db = Canon(f"{d}/h"); good = db.commit(vectors(2000)); items = sorted(vectors(2000).items())
    def tree(level, entries, nodes):
        raw = encode(level, entries); nodes[H(raw)] = raw; return H(raw)
    for entries in (items[:300], items[:2][::-1], [items[0]] * 2):
        nodes = {}; root = tree(0, entries, nodes)
        try: db.pull(Peer(nodes, root)); raise AssertionError("accepted a bad tree")
        except ValueError: pass
    for cut in (1, 7, 1000):                             # split in an arbitrary place
        nodes = {}
        root = tree(1, [(p[-1][0], tree(0, p, nodes)) for p in (items[:cut], items[cut:])], nodes)
        try: db.pull(Peer(nodes, root)); raise AssertionError("accepted a bad split")
        except ValueError: pass
    assert db.root == good and db.check()
    for k, v, ok in ((4096, 1 << 20, True), (4097, 1, False), (65535, 1, False), (1, (1 << 20) + 1, False)):
        nodes = {}; root = tree(0, [(b"k" * k, b"v" * v)], nodes)
        if ok: db.pull(Peer(nodes, root)); assert db.root == root; good = root
        else: refuses(db.pull, Peer(nodes, root))
        assert db.root == good and db.check()
    nodes = {}; refuses(db.pull, Peer(nodes, tree(1, [(b"a", b"short"), (b"b", bytes(32))], nodes)))
    db.close()

def test_crash_safety(d):
    p = f"{d}/c"; db = Canon(p)
    first = db.commit(vectors(300)); cut = db.end
    second = db.commit({b"x": b"y"}); size = db.end; db.close()
    data = open(p, "rb").read()
    for n in range(cut, size + 1):                      # crash after every possible byte
        open(p, "wb").write(data[:n]); db = Canon(p)
        assert db.root == (second if n == size else first); db.close()
    for n in range(0, 9):                               # crash while creating the file
        open(p, "wb").write(data[:n]); db = Canon(p); assert db.root == EMPTY; db.close()
        for start in (0, n):                            # zeros where the header was not yet written
            open(p, "wb").write(data[:start] + bytes(8 - start)); db = Canon(p); assert db.root == EMPTY; db.close()
    for other in (bytes(9), b"CANON0x\n", b"\0important"):
        open(p, "wb").write(other); refuses(Canon, p); assert open(p, "rb").read() == other
    bad = bytearray(data); bad[20] ^= 1                  # damage before the last commit
    open(p, "wb").write(bad)
    try: Canon(p); raise AssertionError("accepted corruption")
    except ValueError: pass
    assert open(p, "rb").read() == bytes(bad), "damaged file was modified"
    open(p, "wb").write(data); start = len(data); db = Canon(p); db.commit({b"z": b"1"}); size = db.end; db.close()
    data = open(p, "rb").read()                         # three commits now
    for i in range(size):                               # flip every byte, one at a time
        bad = bytearray(data); bad[i] ^= 0x2D
        open(p, "wb").write(bad)
        try: db = Canon(p)
        except ValueError:
            assert open(p, "rb").read() == bytes(bad); continue
        assert i >= start and db.root == second, ("silent data loss", i); db.close()
    open(p, "wb").write(b"important")
    try: Canon(p); raise AssertionError("overwrote a foreign file")
    except ValueError: pass

def test_kill_9(d):
    p = f"{d}/k"
    code = ("import sys\nfrom canon import Canon\ndb=Canon(sys.argv[1]); i=sum(1 for _ in db.scan())\n"
            "while True:\n db.commit({b'%08d'%i:b'v'*100}); print(i,flush=True); i+=1\n")
    acked = -1
    for trial in range(30):
        proc = subprocess.Popen([sys.executable, "-c", code, p], stdout=subprocess.PIPE, cwd=os.path.dirname(os.path.abspath(__file__)))
        for _ in range(random.randrange(1, 40)): acked = int(proc.stdout.readline())
        proc.kill(); proc.wait()
        db = Canon(p); keys = [int(k) for k, _ in db.scan()]; db.close()
        assert keys == list(range(len(keys))) and len(keys) > acked, "lost an acknowledged commit"

def test_kill_9_rust(d, *how):
    """Kill the Rust engine at random moments; Python then checks that no acknowledged write is missing."""
    p, cwd = f"{d}/churn{len(how)}", os.path.join(HERE, "rust")
    subprocess.run(["cargo", "build", "-q", "--release", "--example", "churn"], check=True, cwd=cwd)
    exe = os.path.join(os.environ.get("CARGO_TARGET_DIR", os.path.join(cwd, "target")), "release", "examples", "churn")
    start = during = 0
    for trial in range(150):
        with open(f"{d}/out", "w+") as out:
            proc = subprocess.Popen([exe, p, str(start), *how], stdout=out)
            time.sleep(0.01 + random.random() * 0.05); proc.kill(); proc.wait()
            out.seek(0); lines = out.read().split("\n")[:-1]
        during += os.path.exists(p + ".compact")
        acked = int(lines[-1]) if lines else start - 1
        db = Canon(p); have = {int(k): int(v[-15:]) for k, v in db.scan()}; ok = db.check(); db.close()
        last = max(have.values(), default=-1)
        assert ok and last in (acked, acked + 1), ("lost an acknowledged write", acked, last)
        assert have == {i % 500: i for i in range(max(0, last - 499), last + 1)}
        start = last + 1
    assert during > 10, "the kills missed every compaction"
    return start, during

def test_second_implementation(cases):
    cases = cases + [(vectors(n), build(sorted(vectors(n).items()))) for n in (0, 1, 1000, 100000)]
    text = "".join(",".join(f"{k.hex()}:{v.hex()}" for k, v in m.items()) + "\n" for m, _ in cases)
    out = subprocess.run(["node", "conform.mjs"], input=text, capture_output=True, text=True, check=True,
                         cwd=os.path.dirname(os.path.abspath(__file__))).stdout.split()
    assert out == [r.hex() for _, r in cases], "implementations disagree"
    if shutil.which("cargo"):
        rust = subprocess.run(["cargo", "run", "-q", "--release", "--example", "roots"], input=text, capture_output=True,
                              text=True, check=True, cwd=os.path.join(HERE, "rust")).stdout.split()
        assert rust == out, "rust disagrees"
    return len(cases)

def test_read_rust_file(d):
    """A file written by Rust, with edits still unfolded, gives the same root when Python folds it."""
    for n, folded in ((0, False), (5000, True)):
        subprocess.run(["cargo", "run", "-q", "--release", "--example", "write", f"{d}/x{n}", str(n)], check=True,
                       cwd=os.path.join(HERE, "rust"))
        db = Canon(f"{d}/x{n}")
        want = vectors(n); want.update({b"k%06d" % i: b"edited" for i in range(10)}); want.pop(b"k000003", None)
        want.update({b"k%06d" % (i * 7 % n): b"again%d" % i for i in range(n // 4)})
        assert db.root == build(sorted(want.items())) and db.check(); db.close()

if __name__ == "__main__":
    d = tempfile.mkdtemp(); cases = []
    for seed in range(8): cases += test_random_ops_stay_canonical(d, seed)
    print("random ops: ok")
    test_merge(d); print("merge: ok")
    test_hostile_peer(d); print("hostile peer: ok")
    test_crash_safety(d); print("crash safety: ok")
    test_kill_9(d); print("kill -9: ok")
    if shutil.which("node"): print("python == javascript == rust on", test_second_implementation(cases), "cases")
    if shutil.which("cargo"): test_read_rust_file(d); print("python reads rust files: ok")
    if shutil.which("cargo"): 
        for how in ((), ("compact",)): print("kill -9 rust: ok, %d writes, %d kills mid-compaction" % test_kill_9_rust(d, *how))
    shutil.rmtree(d)
