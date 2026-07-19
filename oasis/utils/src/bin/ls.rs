//! ls - minimal ls using walkdir-free logic.

use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = args.first().map(|s| PathBuf::from(s)).unwrap_or_else(|| PathBuf::from("."));
    match fs::read_dir(&dir) {
        Ok(rd) => {
            let mut entries: Vec<String> = Vec::new();
            for e in rd.flatten() {
                entries.push(e.file_name().to_string_lossy().into_owned());
            }
            entries.sort();
            for e in entries { println!("{}", e); }
        }
        Err(e) => eprintln!("ls: {:?}: {}", dir, e),
    }
}
