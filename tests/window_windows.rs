// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatty's own window on Windows, in its real process and container, from the part with your keys.
#![cfg(windows)]

use std::time::{Duration, Instant};

use chatty::parts::start::{make, Made};
use chatty::parts::window::{Pane, HUNG};
use chatty::sandbox::Part;
use chatty::surface::{FromWindow, Picture, ToWindow};

/// Not a test of its own: the parts of Chatty that the other starts.
#[test]
fn a_part_of_chatty() {
    if std::env::var_os("CHATTY_PART").is_some() {
        let code = chatty::starter::run(&[]);
        assert_eq!(code, Some(0), "a part of Chatty failed");
    }
}

/// Wait until the window has said this, whatever else it says before.
fn hear(pane: &mut Pane, wanted: impl Fn(&FromWindow) -> bool) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let heard = async { while !wanted(&pane.heard.recv().await.expect("the window is gone")) {} };
        tokio::time::timeout(Duration::from_secs(60), heard).await.expect("the window does not answer");
    });
}

#[test]
fn the_window_answers_from_its_container_and_can_be_ended() {
    let Made { workers, key_holder, window, .. } = make(|_| vec!["--exact", "a_part_of_chatty", "--nocapture"], true).unwrap();
    let (_others, pane) = key_holder.others().unwrap();
    let mut pane = pane.expect("a window");
    assert!(window.is_some());
    pane.glass.send(ToWindow::Alive).unwrap();
    hear(&mut pane, |said| *said == FromWindow::Alive);
    pane.glass.send(ToWindow::Show(Picture { number: 7, width: 900, height: 600, ..Picture::default() })).unwrap();
    hear(&mut pane, |said| *said == FromWindow::Shown(7));
    pane.glass.send(ToWindow::Wipe).unwrap();
    hear(&mut pane, |said| *said == FromWindow::Wiped);

    let window = &workers.iter().find(|working| working.part == Part::Window).expect("its process").worker;
    assert_eq!(window.ended(), None);
    pane.glass.end();
    let asked = Instant::now();
    while window.ended().is_none() {
        assert!(asked.elapsed() < Duration::from_secs(30), "it goes on");
        std::thread::yield_now();
    }
    assert_eq!(window.ended(), Some(HUNG));
}
