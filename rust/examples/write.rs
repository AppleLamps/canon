// Interop: write n rows, fold them, then log edits without folding.
use canon::Canon;
fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut db = Canon::open(&args[1])?;
    let n: u32 = args[2].parse().unwrap();
    db.commit((0..n).map(|i| (format!("k{i:06}").into_bytes(), Some(format!("v{i}").into_bytes()))))?;
    db.root()?;
    db.commit((0..10).map(|i| (format!("k{i:06}").into_bytes(), Some(b"edited".to_vec()))))?;
    db.commit([(b"k000003".to_vec(), None)])?;
    db.fold_at = 3000; // from here on a fold is always under way
    for i in 0..n / 4 { db.commit([(format!("k{:06}", i * 7 % n).into_bytes(), Some(format!("again{i}").into_bytes()))])? }
    Ok(())
}
