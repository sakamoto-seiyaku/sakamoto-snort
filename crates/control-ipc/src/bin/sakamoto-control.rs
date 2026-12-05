fn main() {
    std::process::exit(sakamoto_control_ipc::cli::run(std::env::args().skip(1)));
}
