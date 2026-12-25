//! The `chatty` command.

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let ended = chatty::starter::run(&arguments); // on Windows and Linux, the real Chatty is another process
    std::process::exit(ended.unwrap_or_else(|| chatty::cli::main(arguments)));
}
