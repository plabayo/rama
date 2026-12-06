//! Native Windows compartment and interface fixture. See `windows_compartment_probe/README.md`.

#[cfg(not(windows))]
fn main() {
    eprintln!("Run this probe on native Windows");
    std::process::exit(1);
}

#[cfg(windows)]
#[path = "windows_compartment_probe/probe.rs"]
mod probe;

#[cfg(windows)]
#[path = "windows_compartment_probe/open_bench.rs"]
mod open_bench;

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    probe::run()
}
