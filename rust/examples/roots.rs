// Conformance: one case per stdin line, "hexkey:hexvalue,..."; prints one root per line.
use canon::Canon;
use std::io::BufRead;
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
fn main() -> std::io::Result<()> {
    let dir = std::env::temp_dir().join(format!("canon-roots-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    for (n, line) in std::io::stdin().lock().lines().enumerate() {
        let entries: Vec<_> = line?.split(',').filter(|p| !p.is_empty())
            .map(|p| { let (k, v) = p.split_once(':').unwrap(); (unhex(k), Some(unhex(v))) }).collect();
        let mut db = Canon::open(dir.join(n.to_string()))?;
        // insert in uneven slices from the back, folding between them, to exercise incremental updates
        let mut left = entries;
        while !left.is_empty() {
            let take = (left.len() * 2 / 3).max(1);
            db.commit(left.split_off(left.len() - take))?;
            db.root()?;
        }
        println!("{}", db.root()?.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    std::fs::remove_dir_all(dir)
}
