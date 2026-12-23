// For the kill tests: overwrite 500 keys forever, folding and cleaning up all the time, and print each write once it is durable.
// With a third argument, call `compact` as well.
use canon::Canon;
fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut db = Canon::open(&args[1])?;
    let size = if args.len() > 3 { 1000 } else { 8000 }; // enough to need a cleanup every few hundred commits
    let mut i: u64 = args[2].parse().unwrap();
    (db.keep_history, db.fold_at, db.checkpoint_at) = (false, 60_000, 20_000);
    loop {
        db.commit([(format!("{:03}", i % 500).into_bytes(), Some(format!("{i:0size$}").into_bytes()))])?;
        println!("{i}");
        i += 1;
        if args.len() > 3 && i % 4 == 0 { db.compact(&[])? }
    }
}
