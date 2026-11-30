use anyhow::Result;
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::PathBuf,
};

pub struct LogFile {
    path: PathBuf,
    max_lines: usize,
    last_len: Option<u64>,
}

fn tail_start(buf: &[u8], n: usize) -> usize {
    let last = buf.len().saturating_sub(1);
    let mut seen = 0;
    for i in (0..buf.len()).rev() {
        if buf[i] == b'\n' && i != last {
            seen += 1;
            if seen == n {
                return i + 1;
            }
        }
    }
    0
}

impl LogFile {
    pub fn new(path: PathBuf, max_lines: usize) -> Self {
        LogFile { path, max_lines: max_lines.max(1), last_len: None }
    }

    pub fn trim(&mut self) -> Result<()> {
        let len = match fs::metadata(&self.path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                self.last_len = None;
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        if self.last_len == Some(len) {
            return Ok(());
        }
        let mut f = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let mut buf = Vec::with_capacity(len as usize);
        f.read_to_end(&mut buf)?;
        let start = tail_start(&buf, self.max_lines);
        if start > 0 {
            f.seek(SeekFrom::Start(0))?;
            f.write_all(&buf[start..])?;
            f.set_len((buf.len() - start) as u64)?;
        }
        self.last_len = Some((buf.len() - start) as u64);
        Ok(())
    }

    pub fn snapshot(&mut self) -> Option<String> {
        if let Err(e) = self.trim() {
            eprintln!("[qnyxd] log trim failed: {e:#}");
        }
        fs::read(&self.path)
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::tail_start;

    #[test]
    fn keeps_last_n() {
        assert_eq!(&b"a\nb\nc\n"[tail_start(b"a\nb\nc\n", 2)..], b"b\nc\n");
        assert_eq!(&b"a\nb\nc"[tail_start(b"a\nb\nc", 2)..], b"b\nc");
        assert_eq!(tail_start(b"a\nb\n", 5), 0);
        assert_eq!(tail_start(b"", 5), 0);
    }
}