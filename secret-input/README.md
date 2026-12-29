# secret-input

Reads keys, pastes and lines from a terminal or a pipe, and overwrites its own
copies of them in memory.

Usual ways to read input leave what was typed behind: in the buffer of
`std::io::stdin`, in a `String` that grew and moved, in a queue of events. This
library reads standard input without such a buffer, and wipes each of its own
with [`zeroize`](https://crates.io/crates/zeroize) once the bytes were handed on.

- `read_line`: a line from a pipe, a file or a terminal, with a limit on its
  length. It reads one byte at a time, so a program you start next gets the rest.
- `poll` and `read`: keys, pastes, the mouse, focus and resizes, from a terminal
  in raw mode.
- `Editor`: a line being typed, with a cursor and a history.
- `Parser`: the same events from bytes that you bring yourself.

```rust,no_run
use std::io;

fn main() -> io::Result<()> {
    // A token from a pipe: at most 1024 bytes, overwritten when it is dropped.
    let token = secret_input::read_line(1024)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    println!("a token of {} bytes", token.len());
    Ok(())
}
```

To ask for a passphrase at a terminal without showing it, see
[`examples/passphrase.rs`](https://github.com/Symantas/chatty/blob/main/secret-input/examples/passphrase.rs).
[`examples/events.rs`](https://github.com/Symantas/chatty/blob/main/secret-input/examples/events.rs)
shows what comes from your terminal.

## What it does not do

- **Hide what is typed.** `read_line` leaves the terminal as it is, so a terminal
  shows the line. Turn on raw mode for a passphrase, as the example does.
- **Wipe what others keep:** the system, the terminal, or your own program. A
  pasted text and a line wipe themselves when dropped. A single key does not, and
  the last one may stay in the library until the next event.
- **Reach every copy.** The compiler may leave some in registers and on the stack.
- **Keep secrets out of swap, core dumps or a debugger.** Use your system's means
  for that.
- **Hide keys from `{:?}`.** Don't log events.

It has not been audited by anyone outside the project.

## Good to know

- It reads standard input past the buffer of `std::io::stdin`. Use one of the
  two, not both, and read events from one thread.
- `Editor` remembers the last 100 lines. Give a passphrase an `Editor` of its
  own, and drop it right after.
- Linux and Windows are tested. Other Unix systems should work, but are not.
- It needs Rust 1.89 or newer.

## License

Free for any noncommercial purpose, under the
[PolyForm Noncommercial License 1.0.0](https://github.com/Symantas/chatty/blob/main/secret-input/LICENSE).
You may use it, change it and pass it on. To make money with it, in a product or
at a company, [ask me](https://github.com/Symantas) for permission first.

This is not an open source license: a project whose own license allows commercial
use can't pass that right on for this library.

## Where it comes from

It was made for [Chatty](https://github.com/Symantas/chatty), an encrypted
messenger, and knows nothing of it. Found a security flaw? Report it privately,
as [SECURITY.md](https://github.com/Symantas/chatty/blob/main/SECURITY.md) says.
