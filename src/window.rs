// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The terminal as a window: opened once, and handed from the pages to the
//! chat without a flash of the command line in between.

use std::io::{stdout, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{BeginSynchronizedUpdate, EndSynchronizedUpdate};
use ratatui::backend::CrosstermBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;

use crate::rings::Moving;

/// The terminal is ours still, for the next window to take over.
static KEPT: AtomicBool = AtomicBool::new(false);

/// What a window shows as it makes way for the next, which goes on from there.
pub struct Last {
    pub shown: Buffer,
    /// Its rings, and the column their space starts at.
    pub rings: Moving,
    pub left: u16,
}

static LAST: Mutex<Option<Last>> = Mutex::new(None);

/// Leave this for the window that follows.
pub fn leave(last: Last) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(last);
}

/// What the window before this one left, once.
pub fn left() -> Option<Last> {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).take()
}

pub struct Window {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    mouse: bool,
    fresh: bool,
}

impl Window {
    /// Take the whole terminal (it is given back on a panic too).
    pub fn open() -> std::io::Result<Window> {
        let terminal = if KEPT.swap(false, Ordering::SeqCst) {
            Terminal::new(CrosstermBackend::new(stdout()))?
        } else {
            let terminal = ratatui::try_init()?;
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = execute!(stdout(), DisableMouseCapture, DisableBracketedPaste);
                hook(info);
            }));
            terminal
        };
        let _ = execute!(stdout(), EnableBracketedPaste);
        let mut window = Window { terminal, mouse: false, fresh: true };
        window.mouse(true);
        Ok(window)
    }

    /// Hear the mouse, or leave it to the terminal, to select text with.
    pub fn mouse(&mut self, on: bool) {
        if self.mouse != on {
            self.mouse = on;
            let _ = if on { execute!(stdout(), EnableMouseCapture) } else { execute!(stdout(), DisableMouseCapture) };
        }
    }

    /// Draw a frame; the terminal shows it all at once, if it can.
    pub fn draw(&mut self, render: impl FnOnce(&mut Buffer)) -> std::io::Result<()> {
        let _ = execute!(stdout(), BeginSynchronizedUpdate);
        let mut result = Ok(());
        if std::mem::take(&mut self.fresh) {
            result = self.terminal.clear(); // whatever was there before must not show through
        }
        let result = result.and_then(|()| self.terminal.draw(|frame| render(frame.buffer_mut())).map(|_| ()));
        let _ = execute!(stdout(), EndSynchronizedUpdate);
        result
    }

    /// Close it. `keep`: another window follows at once, so what is shown stays until then.
    pub fn close(mut self, keep: bool) {
        self.mouse(false);
        let _ = execute!(stdout(), DisableBracketedPaste);
        KEPT.store(keep, Ordering::SeqCst);
        if !keep {
            ratatui::restore();
        }
    }
}

/// Give the terminal back if a window kept it: before anything is printed.
pub fn release() {
    left();
    if KEPT.swap(false, Ordering::SeqCst) {
        ratatui::restore();
    }
}

/// Keys that came at once, sooner than anyone types, are something pasted: on
/// Windows the terminal passes it on key by key. An Enter at its end stays one.
pub fn gather(events: Vec<Event>) -> Vec<Event> {
    const PASTED: usize = 8;
    let mut gathered = Vec::with_capacity(events.len());
    let mut run: Vec<(Event, char)> = Vec::new();
    let flush = |run: &mut Vec<(Event, char)>, gathered: &mut Vec<Event>| {
        let ends = run.iter().rev().take_while(|(_, c)| *c == '\n').count();
        let text = run.len() - ends;
        let keys = if text >= PASTED {
            gathered.push(Event::Paste(run[..text].iter().map(|(_, c)| c).collect()));
            text + ends.saturating_sub(1)
        } else {
            0
        };
        gathered.extend(run.drain(..).skip(keys).map(|(event, _)| event));
    };
    for event in events {
        let c = match &event {
            Event::Key(KeyEvent { kind: KeyEventKind::Release, .. }) => continue,
            // (AltGr is how many keyboards type @ and the like: Windows says Control and Alt)
            Event::Key(KeyEvent { code: KeyCode::Char(c), modifiers, .. })
                if modifiers.difference(KeyModifiers::SHIFT).is_empty()
                    || modifiers.contains(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                Some(*c)
            }
            Event::Key(KeyEvent { code: KeyCode::Enter, .. }) => Some('\n'),
            _ => None,
        };
        match c {
            Some(c) => run.push((event, c)),
            None => {
                flush(&mut run, &mut gathered);
                gathered.push(event);
            }
        }
    }
    flush(&mut run, &mut gathered);
    gathered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(text: &str) -> Vec<Event> {
        let code = |c| if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) };
        text.chars()
            .flat_map(|c| {
                let press = KeyEvent::new(code(c), KeyModifiers::NONE);
                [Event::Key(press), Event::Key(KeyEvent { kind: KeyEventKind::Release, ..press })]
            })
            .collect()
    }

    #[test]
    fn what_windows_passes_on_key_by_key_is_a_paste_again() {
        let enter = Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(gather(keys("chatty2.\nabc")), [Event::Paste("chatty2.\nabc".into())]);
        assert_eq!(gather(keys("a passphrase\n")), [Event::Paste("a passphrase".into()), enter.clone()]);
        // typed: a few at a time
        let typed = gather(keys("ok\n"));
        assert!(typed.len() == 3 && typed[2] == enter);
        let up = Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert_eq!(gather([keys("abcdefgh"), vec![up.clone()], keys("x")].concat())[..2], [Event::Paste("abcdefgh".into()), up]);
        assert!(gather(vec![]).is_empty());
    }
}
