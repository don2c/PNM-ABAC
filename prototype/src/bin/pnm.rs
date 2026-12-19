//! Experiment driver entry point (see src/driver.rs).
fn main() {
    pnmabac::driver::run(std::env::args().collect());
}
