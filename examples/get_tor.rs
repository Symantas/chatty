fn main() {
    chatty::tor_bundle::get_asked(&|percent| print!("{percent}% ")).unwrap();
    println!("\n{:?}", chatty::tor_bundle::find());
}
