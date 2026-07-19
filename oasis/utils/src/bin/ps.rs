//! ps - list processes.
//!
//! The real implementation reads `/proc`.  In hosted mode we list
//! threads via /proc on the current host, so it even works during
//! development.

use std::fs;

fn main() {
    println!("{:>6} {:>6}  CMD", "PID", "PPID");
    // Enumerate `/proc/<pid>/stat` if available (Linux hosts); else
    // print a placeholder table.
    match fs::read_dir("/proc") {
        Ok(rd) => {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.chars().all(|c| c.is_ascii_digit()) { continue; }
                let pid: i32 = name.parse().unwrap();
                let stat = fs::read_to_string(e.path().join("stat")).unwrap_or_default();
                let comm = stat.split('(').nth(1).and_then(|s| s.split(')').next())
                    .unwrap_or("?").to_string();
                let ppid: i32 = stat.split(')').nth(1).unwrap_or("")
                    .split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                println!("{pid:>6} {ppid:>6}  {comm}");
            }
        }
        Err(_) => {
            println!("{:>6} {:>6}  {}", 1, 0, "init");
            println!("{:>6} {:>6}  {}", 2, 1, "pkgrsd");
        }
    }
}
