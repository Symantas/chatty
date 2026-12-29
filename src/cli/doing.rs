// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What you asked for in Chatty's own window and is not done yet. All of it goes on beside the loop that hears you: however
//! long something takes, you can go on, and a lock is heeded at once.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::task::Poll;

use crate::app::{Act, Came};
use crate::screen::BoxFuture;

use super::*;

/// Of these, one is done after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    /// Whether friends can reach you.
    Reach,
    /// What may change your store, or needs your passphrase.
    Change,
}

fn lane(act: &Act) -> Option<Lane> {
    match act {
        Act::Reach(_) => Some(Lane::Reach),
        Act::Write(_) | Act::Look | Act::CodeDropped => None,
        _ => Some(Lane::Change),
    }
}

struct Now<'a> {
    /// None: nobody waits for an answer.
    number: Option<u32>,
    lane: Option<Lane>,
    work: BoxFuture<'a, Came>,
}

pub(super) struct Doing<'a> {
    shell: &'a ChatShell,
    /// In the order they began.
    now: Vec<Now<'a>>,
    later: VecDeque<(u32, Act)>,
}

impl<'a> Doing<'a> {
    pub fn new(shell: &'a ChatShell) -> Doing<'a> {
        Doing { shell, now: Vec::new(), later: VecDeque::new() }
    }

    /// Do this, at once or as soon as it is its turn. `locked`: whether Chatty is.
    pub fn begin(&mut self, number: u32, act: Act, locked: bool) {
        if locked && !matches!(act, Act::Write(_) | Act::CodeDropped) {
            return; // it locked just as you asked for it
        }
        self.later.push_back((number, act));
        self.go_on();
    }

    /// Something else that takes its time.
    pub fn beside(&mut self, work: impl Future<Output = ()> + Send + 'a) {
        let work = async {
            work.await;
            Came::Done
        };
        self.now.push(Now { number: None, lane: None, work: Box::pin(work) });
    }

    fn go_on(&mut self) {
        let mut at = 0;
        while let Some((_, act)) = self.later.get(at) {
            let lane = lane(act);
            if lane.is_some() && self.now.iter().any(|now| now.lane == lane) {
                at += 1;
                continue;
            }
            let Some((number, act)) = self.later.remove(at) else { return };
            let shell = self.shell;
            let work: BoxFuture<'a, Came> = match act {
                Act::Write(to) => Box::pin(shell.write(number, to)),
                act => Box::pin(shell.act(act)),
            };
            self.now.push(Now { number: Some(number), lane, work });
        }
    }

    /// Chatty has locked: what has not begun is dropped, but for the messages, which wait until it is open.
    pub fn lock(&mut self) {
        self.later.clear();
        self.shell.lock();
    }

    /// Go on with all of it until something is done: its number, and what came of it. It may be dropped at any time.
    pub async fn done(&mut self) -> (u32, Came) {
        poll_fn(|cx| loop {
            let ready = self.now.iter_mut().enumerate().find_map(|(at, now)| match now.work.as_mut().poll(cx) {
                Poll::Ready(came) => Some((at, came)),
                Poll::Pending => None,
            });
            let Some((at, came)) = ready else { return Poll::Pending };
            let number = self.now.remove(at).number;
            self.go_on();
            if let Some(number) = number {
                return Poll::Ready((number, came));
            }
        })
        .await
    }

    pub fn is_empty(&self) -> bool {
        self.now.is_empty()
    }

    /// The numbers of what is not done.
    pub fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        self.now.iter().filter_map(|now| now.number).chain(self.later.iter().map(|(number, _)| *number))
    }
}
