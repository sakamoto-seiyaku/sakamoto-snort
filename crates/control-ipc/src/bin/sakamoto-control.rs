#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
fn main() {
    std::process::exit(sakamoto_control_ipc::cli::run(std::env::args().skip(1)));
}

#[cfg(not(all(unix, any(target_os = "linux", target_os = "android"))))]
fn main() {
    eprintln!("sakamoto-control: --socket requires Linux or Android");
    std::process::exit(1);
}
