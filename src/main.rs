//! The `chatty` command.

fn main() {
    std::process::exit(chatty::cli::main(std::env::args().skip(1).collect()));
}
