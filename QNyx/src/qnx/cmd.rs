use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SEARCH: [&str; 4] = ["/sbin", "/usr/sbin", "/bin", "/usr/bin"];

fn locate(tool: &str) -> PathBuf {
    for dir in SEARCH {
        let p = Path::new(dir).join(tool);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(tool) 
}

fn describe(tool: &str, args: &[&str]) -> String {
    format!("{} {}", tool, args.join(" "))
}


pub(crate) fn run(tool: &str, args: &[&str]) -> Result<(), String> {
    output(tool, args).map(|_| ())
}


pub(crate) fn output(tool: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(locate(tool))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{}: {}", describe(tool, args), e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let err = err.trim();
        Err(format!("{}: {}", describe(tool, args), if err.is_empty() { "failed" } else { err }))
    }
}
