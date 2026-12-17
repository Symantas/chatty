// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The `chatty` command.

fn main() {
    std::process::exit(chatty::cli::main(std::env::args().skip(1).collect()));
}
