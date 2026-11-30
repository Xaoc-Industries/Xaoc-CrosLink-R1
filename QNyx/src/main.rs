#[cfg(not(target_os = "android"))]
fn main() -> anyhow::Result<()> {
    qnyx::run()
}

#[cfg(target_os = "android")]
fn main() {}