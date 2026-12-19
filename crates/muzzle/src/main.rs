fn main() {
    // The one read of the process environment: the inherited snapshot (CLI-RUN-005, CLI-CMD-006).
    let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().collect();
    let code = muzzle_cli::main_entry(std::env::args_os().skip(1).collect(), env);
    std::process::exit(code);
}
