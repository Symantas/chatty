// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How the window looks: the list of chats, the open chat with its bubbles, and the pages in front of both.
//!
//! What a friend wrote is a `Text` inside its own bubble, or the one line under the friend's name in the list. It is cut
//! where that ends, and no part of it is ever a button.

use super::*;
use crate::crypto::sha256;
use crate::rings::seed;
use crate::screen::{close_gaps, displayable, Style};
use crate::surface::text::{width, wrap};
use crate::surface::{colors, FilesTo, Icon, Picture, Weight};
use crate::ui::theme::*;
use crate::ui::{at, Box, Button, Kind, Sheet};

/// How wide the list of chats is in a window as wide as this.
pub(super) fn side(window: i32) -> i32 {
    if window < NARROW {
        SLIM
    } else {
        SIDE
    }
}

/// Whether friends can reach you, or will in a moment.
pub(super) fn reachable(state: &State) -> bool {
    state.own.as_ref().and_then(|own| own.reach).map_or(state.connection != HIDDEN, |(_, on)| on)
}

/// The ring of a chat: its shape, its colour, and the letter on it.
fn ring_of(state: &State, chat: Option<&Conversation>) -> ([u8; 8], crate::look::Rgb, String) {
    let key = |name| state.chats.as_ref().and_then(|chats| chats.key(name)).map(|key| seed(&key));
    let seed = match chat {
        None => key(None),
        Some(chat) if chat.group().is_none() => key(Some(chat.name())),
        // A group has no key: its name makes the ring.
        Some(chat) => sha256(chat.name().as_bytes()).first_chunk().copied(),
    }
    .unwrap_or_default();
    let color = if chat.is_some() { RINGS[usize::from(seed[7]) % RINGS.len()] } else { colors::YOU };
    let letter = chat.map_or(HOME_NAME, Conversation::name).chars().next().unwrap_or(' ').to_uppercase().collect();
    (seed, color, letter)
}

/// The ring of someone in a list: for the pages too.
pub(super) fn small_ring(state: &State, sheet: &mut Sheet<'_, Tap>, x: i32, y: i32, size: i32, chat: Option<&Conversation>) {
    let (_, color, letter) = ring_of(state, chat);
    sheet.face(x, y, size, color, &letter);
}

/// What Chatty itself said is under this name.
const HOME_NAME: &str = "Chatty";

/// A line of a chat, as it is shown.
struct Said {
    /// None: Chatty.
    by: Option<By>,
    text: String,
    warning: bool,
}

#[derive(PartialEq)]
struct By {
    name: String,
    time: String,
    you: bool,
    /// The group that a message claims, which is not one of yours.
    claims: Option<String>,
    /// What Chatty says of a file, not what they wrote.
    file: bool,
}

impl Said {
    fn of(line: &Line) -> Said {
        let words = Words::of(line);
        let file = line.parts.iter().any(|(style, _)| *style == Style::File);
        let by = words.by.map(|(time, name, you)| By {
            name: name.to_owned(),
            time: time.to_owned(),
            you,
            claims: words.unconfirmed.map(str::to_owned),
            file,
        });
        let text = displayable(&words.text);
        let text = if by.as_ref().is_some_and(|by| !by.you) { close_gaps(&text) } else { text.into_owned() };
        Said { by, text, warning: line.is_warning() }
    }

    /// A message of yours that is not sent yet.
    fn waiting(text: &str) -> Said {
        let by = By { name: "you".into(), time: "waiting".into(), you: true, claims: None, file: false };
        Said { by: Some(by), text: displayable(text).into_owned(), warning: false }
    }

    /// Whether `next` goes on with it: of the same person, within the same minute.
    fn goes_on(&self, next: &Said) -> bool {
        self.by.as_ref().zip(next.by.as_ref()).is_some_and(|(a, b)| a == b && !a.file)
    }
}

/// A bubble, or a line of Chatty's, measured.
struct Piece {
    said: Said,
    lines: Vec<std::ops::Range<usize>>,
    /// All of it, from the edge of the chat.
    wide: i32,
    high: i32,
    /// Who wrote it, over the bubble, in a group. And what it claims.
    over: Vec<(String, crate::look::Rgb)>,
    /// The time is under the last line, as it does not fit beside it.
    time_under: bool,
    last: bool,
    /// Free space above.
    above: i32,
}

impl Piece {
    fn new(said: Said, older: Option<&Said>, newer: Option<&Said>, room: i32, group: bool) -> Piece {
        let above = if older.is_some_and(|older| older.goes_on(&said)) { CLOSE } else { SPACE };
        let last = !newer.is_some_and(|newer| said.goes_on(newer));
        let Some(by) = &said.by else {
            let lines = wrap(&said.text, SMALL.size, Weight::Regular, room.max(1) as u16);
            let high = lines.len() as i32 * SMALL.line;
            return Piece { said, lines, wide: room, high, over: vec![], time_under: false, last, above: SPACE };
        };
        let most = (room.min(BUBBLE) - 2 * BUBBLE_X).max(1);
        let lines = wrap(&said.text, BODY.size, Weight::Regular, most as u16);
        let long = |line: &std::ops::Range<usize>| i32::from(width(&said.text[line.clone()], BODY.size, Weight::Regular));
        let mut wide = lines.iter().map(long).max().unwrap_or(0);
        let mut time_under = false;
        if last {
            let time = i32::from(width(&by.time, TIME.size, Weight::Regular));
            let beside = lines.last().map_or(0, long) + WORD_PAD + time;
            time_under = beside > most;
            wide = wide.max(if time_under { time.min(most) } else { beside });
        }
        let mut over = Vec::new();
        if group && !by.you && above != CLOSE {
            over.push((by.name.clone(), colors::QUIET));
        }
        if let Some(claims) = &by.claims {
            over.push((format!("For a group you don't have: {claims}"), colors::DANGER_WORD));
        }
        let rows = lines.len() as i32 + i32::from(time_under);
        let high = rows * BODY.line + 2 * BUBBLE_Y + over.len() as i32 * SMALL.line;
        Piece { wide: wide + 2 * BUBBLE_X, lines, high, over, time_under, last, above, said }
    }

    fn draw(&self, sheet: &mut Sheet<'_, Tap>, x: i32, mut y: i32, room: i32) {
        let text = &self.said.text;
        let Some(by) = &self.said.by else {
            let color = if self.said.warning { colors::DANGER_WORD } else { colors::QUIET };
            for line in &self.lines {
                sheet.text(at(x, y, room, SMALL.line), SMALL, Weight::Regular, color, &text[line.clone()]);
                y += SMALL.line;
            }
            return;
        };
        for (over, color) in &self.over {
            sheet.text(at(x, y, room, SMALL.line), SMALL, Weight::Regular, *color, over);
            y += SMALL.line;
        }
        let left = if by.you { x + room - self.wide } else { x };
        let bubble = at(left, y, self.wide, self.high - self.over.len() as i32 * SMALL.line);
        let tail = if self.last { TAIL } else { ROUND };
        let radius = if by.you { [ROUND, ROUND, tail, ROUND] } else { [ROUND, ROUND, ROUND, tail] };
        if by.file && !by.you {
            // No message looks like this, whatever is in the name of the file.
            sheet.outline(bubble, ROUND, colors::LINE);
        } else {
            sheet.fill(bubble, radius, if by.you { colors::YOU } else { colors::RAISED });
        }
        let inside = self.wide - 2 * BUBBLE_X;
        let color = if by.file { colors::QUIET } else { colors::TEXT };
        let (left, mut y, mut end) = (left + BUBBLE_X, y + BUBBLE_Y, 0);
        for line in &self.lines {
            end = sheet.text(at(left, y, inside, BODY.line), BODY, Weight::Regular, color, &text[line.clone()]);
            y += BODY.line;
        }
        if self.last {
            let place = if self.time_under {
                at(left, y, inside, TIME.line)
            } else {
                at(left + end + WORD_PAD, y - BODY.line, inside - end - WORD_PAD, TIME.line)
            };
            sheet.text(place, TIME, Weight::Regular, if by.you { YOU_TIME } else { colors::QUIET }, &by.time);
        }
    }
}

/// "1 new message", or nothing.
fn waiting(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some("1 new message is waiting.".into()),
        n => Some(format!("{n} new messages are waiting.")),
    }
}

/// About how high the page is that asks before your keys are erased.
const ERASE: i32 = 270;

impl State {
    /// The window as it is now.
    pub(super) fn picture(&mut self) -> Picture {
        let mut own = self.own.take().expect("a window of its own");
        let mut hands = std::mem::take(&mut own.hands);
        // Once more if a page has just come and its first field is lit, or if a key went where the page has to scroll to.
        let picture = loop {
            let mut sheet = Sheet::new(own.size, &hands);
            let (down, unread) = (own.down, self.unread.len());
            self.lay_out_all(&mut own, &mut sheet);
            let seen = self.unread.len() != unread; // (the list was laid out before)
            let too_far = own.down != down; // (the page ends before that)
            let (picture, laid) = sheet.done();
            let again = hands.take(laid);
            let look_for = std::mem::take(&mut own.look_for).then(|| hands.to_see()).flatten();
            let scrolled = look_for.is_some_and(|spot| {
                let (top, end) = (BAR + GAP, i32::from(own.size.1) - GAP);
                let by = if spot.bottom() > end { spot.bottom() - end } else { 0 };
                let by = if spot.y - by < top { spot.y - top } else { by };
                let before = own.down;
                own.down = (own.down + by).clamp(0, own.most);
                own.down != before
            });
            if !again && !scrolled && !too_far && !seen {
                break picture;
            }
        };
        own.hands = hands;
        self.own = Some(own);
        picture
    }

    fn lay_out_all(&mut self, own: &mut Own, sheet: &mut Sheet<'_, Tap>) {
        if self.panic.erase.is_some() && self.panic.asks(Instant::now()) {
            return self.erase_page(sheet);
        }
        let beside = side(sheet.all.w);
        let room = at(beside, 0, sheet.all.w - beside, sheet.all.h);
        if self.hidden() {
            // Another window is in front, such as the one that you drag a file from.
            let only_covered = self.door.lock.is_none() && self.door.asks.is_none() && own.page == Page::Chat && own.pop.is_none();
            if let (true, Some(chat)) = (only_covered, self.current()) {
                Self::takes_files(own, sheet, at(room.x, room.bottom() - BAR, room.w, BAR), &chat);
            }
            return self.door_page(sheet);
        }
        self.chats_beside(own, sheet, at(0, 0, beside, sheet.all.h));
        sheet.fill(room, [0; 4], colors::PANEL);
        if own.page == Page::Chat {
            self.chat_page(own, sheet, room);
        } else {
            self.other_page(own, sheet, room);
        }
        if let Some(pop) = own.pop {
            self.menu(own, sheet, room, pop);
        }
    }

    // --- the list ----------------------------------------------------------------------------

    fn chats_beside(&self, own: &mut Own, sheet: &mut Sheet<'_, Tap>, room: Box) {
        let slim = room.w < SIDE;
        let icons = [
            (Icon::Plus, "Add a friend or group", Tap::Go(Page::Add)),
            (Icon::Settings, "Settings", Tap::Go(Page::Settings)),
            (Icon::Lock, "Lock now", Tap::Lock),
        ];
        let edge = (SLIM - BUTTON) / 2;
        // The buttons are under the list, and with room for it each says what it does: whoever takes the lock for the settings is
        // asked for a passphrase again and again. Only adding someone is over the list.
        let under = 2 * edge + if slim { 3 * BUTTON + GAP } else { 2 * BUTTON };
        let top = if slim { edge } else { BAR };
        let list = at(0, top, room.w, (room.h - top - under + if slim { edge } else { 0 }).max(0));
        if !slim {
            sheet.text(at(EDGE, 0, room.w - EDGE - BUTTON - edge, BAR), BODY, Weight::Bold, colors::TEXT, "Chats");
        }
        let mut y = list.bottom() + edge;
        for (icon, name, tap) in icons {
            let lit = matches!(&tap, Tap::Go(page) if *page == own.page);
            if slim {
                y += if tap == Tap::Lock { GAP } else { 0 };
                sheet.icon(edge, y, icon, name, colors::QUIET, lit, tap);
            } else if icon == Icon::Plus {
                sheet.icon(room.w - edge - BUTTON, (BAR - BUTTON) / 2, icon, name, colors::QUIET, lit, tap);
                continue;
            } else {
                sheet.icon_row(at(edge, y, room.w - 2 * edge, BUTTON), icon, name, colors::QUIET, lit, tap);
            }
            y += BUTTON;
        }
        let chats = self.listed();
        let open = self.open_key();
        let most = (chats.len() as i32 * ROW - list.h).max(0);
        // Where the keys go in the list has to be seen.
        if let (true, Some(Tap::Chat(key))) = (own.look_for, sheet.focus()) {
            if let Some(n) = chats.iter().position(|chat| key_of(chat.as_ref()) == *key) {
                let top = n as i32 * ROW;
                own.list = own.list.min(top).max(top + ROW - list.h);
            }
        }
        own.list = own.list.clamp(0, most);
        sheet.clip = list;
        for (n, chat) in chats.iter().enumerate() {
            let place = at(0, list.y + n as i32 * ROW - own.list, room.w, ROW);
            let key = key_of(chat.as_ref());
            let here = own.page == Page::Chat && key == open;
            self.chat_row(sheet, place, chat.as_ref(), key, here, slim);
        }
        sheet.clip = sheet.all;
    }

    fn chat_row(&self, sheet: &mut Sheet<'_, Tap>, place: Box, chat: Option<&Conversation>, key: Option<String>, here: bool, slim: bool) {
        let name = chat.map_or(HOME_NAME, Conversation::name);
        let over = sheet.spot(place, name, Tap::Chat(key.clone()), Kind::Button);
        if place.within(sheet.clip).is_empty() {
            return; // (only a key goes there: nothing of it is opened)
        }
        if here || over {
            let color = if here { colors::RAISED } else { colors::PANEL };
            sheet.fill(at(place.x + NEAR, place.y + CLOSE, place.w - 2 * NEAR, place.h - 2 * CLOSE), [ROW_CORNER; 4], color);
        }
        let left = if slim { (place.w - RING) / 2 } else { EDGE };
        let ring = place.y + (ROW - RING) / 2;
        small_ring(self, sheet, left, ring, RING, chat);
        let online = chat.filter(|chat| chat.group().is_none()).and_then(|chat| self.chats.as_ref()?.online(chat.name()));
        if online == Some(true) {
            let (x, y) = (left + RING - DOT, ring + RING - DOT);
            sheet.fill(at(x - CLOSE, y - CLOSE, DOT + 2 * CLOSE, DOT + 2 * CLOSE), [(DOT / 2 + CLOSE) as u8; 4], colors::GROUND);
            sheet.fill(at(x, y, DOT, DOT), [(DOT / 2) as u8; 4], colors::HERE);
        }
        let new = key.as_ref().and_then(|key| self.unread.iter().find(|(chat, _)| chat == key)).map_or(0, |(_, count)| *count);
        if slim {
            if new > 0 {
                sheet.fill(at(left + RING - 10, ring - 1, DOT, DOT), [(DOT / 2) as u8; 4], colors::YOU_OVER);
            }
            return;
        }
        let right = place.w - EDGE;
        let (x, y) = (left + RING + SPACE, place.y + (ROW - BODY.line - SMALL.line - CLOSE) / 2);
        let (under, time) = self.under_name(chat, key.as_deref());
        // When it came is beside the name, and how many are new beside the last of them.
        let wide = i32::from(width(&time, TIME.size, Weight::Regular));
        let color = if new > 0 { colors::YOU_WORD } else { colors::QUIET };
        sheet.text(at(right - wide, y, wide, BODY.line), TIME, Weight::Regular, color, &time);
        sheet.text(at(x, y, right - x - wide - GAP, BODY.line), BODY, Weight::Bold, colors::TEXT, name);
        let mut room = right - x;
        let second = y + BODY.line + CLOSE;
        if new > 0 {
            let count = if new > 99 { "99+".to_owned() } else { new.to_string() };
            let wide = i32::from(width(&count, TIME.size, Weight::Bold));
            let pill = (wide + 2 * NEAR).max(COUNT);
            let top = second + (SMALL.line - COUNT) / 2;
            sheet.fill(at(right - pill, top, pill, COUNT), [(COUNT / 2) as u8; 4], colors::YOU);
            sheet.text(at(right - pill + (pill - wide) / 2, top, wide, COUNT), TIME, Weight::Bold, colors::TEXT, &count);
            room -= pill + GAP;
        }
        let color = if new > 0 { colors::TEXT } else { colors::QUIET };
        sheet.text(at(x, second, room, SMALL.line), SMALL, Weight::Regular, color, &under);
    }

    /// The last thing said in a chat and when, or else whether anybody is there.
    fn under_name(&self, chat: Option<&Conversation>, key: Option<&str>) -> (String, String) {
        let last = self.lines.get(&key.map(str::to_owned)).and_then(|lines| lines.last());
        if let (Some(last), Some(reader)) = (last, self.seal.reader()) {
            let said = Said::of(&last.open(&reader, &kept::place(key)));
            let text = said.text.replace('\n', " ");
            return match said.by {
                Some(by) if by.you => (format!("You: {text}"), by.time),
                Some(by) if chat.is_some_and(|chat| chat.group().is_some()) => (format!("{}: {text}", by.name), by.time),
                Some(by) => (text, by.time),
                None => (text, String::new()),
            };
        }
        (chat.map_or_else(String::new, |chat| self.who_is_there(chat)), String::new())
    }

    fn who_is_there(&self, chat: &Conversation) -> String {
        let Some(chats) = &self.chats else { return String::new() };
        if chat.group().is_some() {
            return chat.recipients().join(", ");
        }
        chats.online(chat.name()).map_or("", |on| if on { "Online" } else { "Offline" }).to_owned()
    }

    // --- the open chat -------------------------------------------------------------------------

    fn chat_page(&mut self, own: &mut Own, sheet: &mut Sheet<'_, Tap>, room: Box) {
        let chat = self.current();
        let key = key_of(chat.as_ref());
        // First what is under it, then what covers its edges.
        let write = if chat.is_some() { self.write_height(room) } else { 0 };
        let mut top = BAR;
        let warning = self.warning.as_ref().map(|said| said.text(&self.seal)).filter(|text| !text.is_empty() && chat.is_some());
        let warning = warning.map(|text| self.warning_strip(room, &text));
        top += warning.as_ref().map_or(0, |(_, high)| *high);
        let view = at(room.x, top, room.w, (room.h - top - write).max(0));
        self.bubbles(own, sheet, view, chat.as_ref(), key);
        if self.chats.is_none() {
            self.starts(sheet, view);
        }
        if chat.is_some() {
            self.write_line(own, sheet, at(room.x, room.h - write, room.w, write), chat.as_ref());
        }
        if let Some((lines, high)) = warning {
            let strip = at(room.x, BAR, room.w, high);
            sheet.fill(strip, [0; 4], colors::DANGER);
            let close = Sheet::<Tap>::button_width("Close", Button::Word);
            let first = BAR + (high - lines.len() as i32 * SMALL.line) / 2;
            for (n, line) in lines.iter().enumerate() {
                let place = at(room.x + CHAT_EDGE, first + n as i32 * SMALL.line, room.w - 3 * CHAT_EDGE - close, SMALL.line);
                sheet.text(place, SMALL, Weight::Regular, colors::TEXT, line);
            }
            sheet.button(room.right() - CHAT_EDGE - close, BAR + (high - BUTTON) / 2, "Close", Button::Word, Tap::CloseWarning);
        }
        self.chat_bar(own, sheet, room, chat.as_ref());
        if chat.is_none() {
            sheet.first = None;
        }
    }

    /// A security warning stands over the messages until it is closed. All of it is in Chatty's own chat.
    fn warning_strip(&self, room: Box, text: &str) -> (Vec<String>, i32) {
        const MOST: usize = 3;
        let close = Sheet::<Tap>::button_width("Close", Button::Word);
        let text = displayable(text.strip_prefix("* ").unwrap_or(text)).replace('\n', " ");
        let wide = (room.w - 3 * CHAT_EDGE - close).max(1);
        let lines = wrap(&text, SMALL.size, Weight::Regular, wide as u16);
        let cut = lines.len() > MOST;
        let mut lines: Vec<String> = lines.into_iter().take(MOST).map(|line| text[line].to_owned()).collect();
        if let (true, Some(last)) = (cut, lines.last_mut()) {
            *last = format!("All of it is under {HOME_NAME}, in the list.");
        }
        let high = (lines.len() as i32 * SMALL.line + 2 * GAP).max(BUTTON + GAP);
        (lines, high)
    }

    fn chat_bar(&self, own: &Own, sheet: &mut Sheet<'_, Tap>, room: Box, chat: Option<&Conversation>) {
        sheet.fill(at(room.x, 0, room.w, BAR), [0; 4], colors::PANEL);
        let (x, right) = (room.x + CHAT_EDGE, room.right() - LEAST - BUTTON);
        let name = chat.map_or(HOME_NAME, Conversation::name);
        let state = match (self.connection.as_str(), chat) {
            (_, None) => String::new(),
            (HIDDEN, _) => "You appear offline".to_owned(),
            (CONNECTED, Some(chat)) if chat.group().is_some() => self.who_is_there(chat),
            (CONNECTED, Some(chat)) => match self.who_is_there(chat) {
                here if here.is_empty() => "Verified".into(),
                here => format!("{here}, verified"),
            },
            _ => self.waits_for(),
        };
        small_ring(self, sheet, x, (BAR - RING_BAR) / 2, RING_BAR, chat);
        let x = x + RING_BAR + SPACE;
        let room = right - x - GAP;
        if state.is_empty() {
            sheet.text(at(x, 0, room, BAR), TITLE, Weight::Bold, colors::TEXT, name);
        } else {
            let top = (BAR - TITLE.line - SMALL.line) / 2;
            sheet.text(at(x, top, room, TITLE.line), TITLE, Weight::Bold, colors::TEXT, name);
            sheet.text(at(x, top + TITLE.line, room, SMALL.line), SMALL, Weight::Regular, colors::QUIET, &state);
        }
        if self.chats.is_none() {
            return; // it only starts
        }
        sheet.icon(
            right,
            (BAR - BUTTON) / 2,
            Icon::More,
            &format!("More for {name}"),
            colors::QUIET,
            own.pop == Some(Pop::Chat),
            Tap::More,
        );
    }

    /// What Chatty waits for, before there are chats.
    fn starts(&self, sheet: &mut Sheet<'_, Tap>, view: Box) {
        let (x, w) = (view.x + CHAT_EDGE, (view.w - 2 * CHAT_EDGE).clamp(1, PAGE));
        let mut y = view.y + CHAT_PAD;
        sheet.clip = view;
        y += sheet.paragraph(x, y, w, BODY, colors::TEXT, &format!("{}...", self.waits_for()));
        sheet.paragraph(
            x,
            y + CLOSE,
            w,
            SMALL,
            colors::QUIET,
            "Your chats are here in a moment. Where the connection is slow, it can take a few minutes.",
        );
        sheet.clip = sheet.all;
    }

    fn waits_for(&self) -> String {
        let mut letters = self.connection.chars();
        letters.next().map_or_else(String::new, |first| first.to_uppercase().chain(letters).collect())
    }

    /// The newest messages at the bottom, and as many above them as there is room for.
    fn bubbles(&mut self, own: &mut Own, sheet: &mut Sheet<'_, Tap>, view: Box, chat: Option<&Conversation>, key: Option<String>) {
        let waiting = self.waiting.shown(&self.seal, key.as_deref());
        let kept = self.lines.get(&key).map_or(0, Vec::len);
        let count = kept + waiting.len();
        let before = std::mem::replace(&mut own.laid, (key.clone(), count));
        if before.0 != key {
            own.up = 0;
        }
        // While you read back, what you read stays where it is.
        let fresh = if own.up > 0 { count.saturating_sub(before.1) } else { 0 };
        let (x, room) = (view.x + CHAT_EDGE, (view.w - 2 * CHAT_EDGE).max(1));
        let group = chat.is_some_and(|chat| chat.group().is_some());
        let mut pieces: Vec<Piece> = Vec::new();
        let mut high = 2 * CHAT_PAD;
        {
            let Some(reader) = self.seal.reader() else { return };
            let place = kept::place(key.as_deref());
            let lines = self.lines.get(&key).map_or(&[][..], Vec::as_slice);
            let open = |i: usize| match lines.get(i) {
                Some(line) => Said::of(&line.open(&reader, &place)),
                None => Said::waiting(&waiting[i - kept]),
            };
            let mut next = count.checked_sub(1).map(open);
            let mut newest: Option<Said> = None;
            for i in (0..count).rev() {
                if pieces.len() >= fresh && high > view.h + own.up {
                    break;
                }
                let Some(this) = next.take() else { break };
                next = i.checked_sub(1).map(open);
                let copy = Said { by: None, text: String::new(), warning: false };
                let by = this.by.as_ref().map(|by| By {
                    name: by.name.clone(),
                    time: by.time.clone(),
                    you: by.you,
                    claims: by.claims.clone(),
                    file: by.file,
                });
                let piece = Piece::new(this, next.as_ref(), newest.as_ref(), room, group);
                newest = Some(Said { by, ..copy });
                let tall = piece.high + piece.above;
                high += tall;
                if pieces.len() < fresh {
                    own.up += tall;
                }
                pieces.push(piece);
            }
        }
        own.up = own.up.clamp(0, (high - view.h).max(0));
        sheet.clip = view;
        let mut bottom = view.bottom() - CHAT_PAD + own.up;
        let mut seen = Vec::new();
        for (n, piece) in pieces.iter().enumerate() {
            let top = bottom - piece.high;
            let place = at(view.x, top, view.w, piece.high);
            if !place.within(view).is_empty() {
                piece.draw(sheet, x, top, room);
                // Read is what was seen to its end.
                if bottom <= view.bottom() && count - 1 - n < kept {
                    seen.push(count - 1 - n);
                }
            }
            bottom = top - piece.above;
        }
        sheet.clip = sheet.all;
        // Seen is what you had the end of before you.
        if own.up == 0 {
            self.unread.retain(|(chat, _)| Some(chat) != key.as_ref());
        }
        let new = key.as_ref().and_then(|key| self.unread.iter().find(|(chat, _)| chat == key)).map_or(0, |(_, count)| *count);
        if new > 0 {
            let name = if new == 1 { "1 new message".to_owned() } else { format!("{new} new messages") };
            let wide = Sheet::<Tap>::button_width(&name, Button::Main);
            sheet.button(view.right() - CHAT_EDGE - wide, view.bottom() - GAP - BUTTON, &name, Button::Main, Tap::Newest);
        }
        if let Some(lines) = self.lines.get_mut(&key) {
            seen.into_iter().for_each(|n| lines[n].drawn = true);
        }
        if let (true, Some(chat)) = (count == 0, chat) {
            let text = format!("Nothing here yet. What you and {} write is kept in memory only, and goes when Chatty closes.", chat.name());
            let place = at(x, view.y + CHAT_PAD, room, 0);
            sheet.clip = view;
            sheet.paragraph(place.x, place.y, room.min(PAGE), SMALL, colors::QUIET, &text);
            sheet.clip = sheet.all;
        }
    }

    // --- the line you write in -------------------------------------------------------------------

    fn write_room(room: Box) -> i32 {
        (room.w - 2 * LEAST - BUTTON - NEAR - BUTTON - GAP - EDGE).max(1)
    }

    fn write_height(&self, room: Box) -> i32 {
        let text = Zeroizing::new(self.input.value(&self.seal));
        let rows = wrap(&text, BODY.size, Weight::Regular, Self::write_room(room) as u16).len() as i32;
        let most = ((room.h - BAR) / 2 / BODY.line).clamp(1, WRITE_ROWS);
        BAR + (rows.clamp(1, most) - 1) * BODY.line
    }

    fn write_line(&self, own: &mut Own, sheet: &mut Sheet<'_, Tap>, place: Box, chat: Option<&Conversation>) {
        let Some(chat) = chat else { return };
        sheet.fill(place, [0; 4], colors::PANEL);
        let foot = place.bottom() - (BAR + BUTTON) / 2;
        let line = at(place.x + LEAST, place.y + GAP + CLOSE, place.w - 2 * LEAST - BUTTON - GAP, place.h - 2 * (GAP + CLOSE));
        sheet.fill(line, [WRITE_ROUND; 4], colors::RAISED);
        sheet.icon(line.x + CLOSE, foot, Icon::Attach, "Send a photo or file", colors::QUIET, false, Tap::Attach);
        let wide = Self::write_room(place);
        let inside = at(line.x + BUTTON + NEAR, place.y + (BAR - BODY.line) / 2, wide, place.h - BAR + BODY.line);
        let name = format!("Write to {}", chat.name());
        sheet.spot(at(inside.x - NEAR, place.y, wide + 2 * NEAR, place.h), &name, Tap::Write, Kind::Field);
        let text = Zeroizing::new(self.input.value(&self.seal));
        if text.is_empty() {
            // (clear of the cursor, which is 2 wide)
            sheet.text(at(inside.x + 5, inside.y, wide - 5, BODY.line), BODY, Weight::Regular, colors::QUIET, &name);
        }
        let cursor = text.char_indices().nth(self.input.cursor).map_or(text.len(), |(at, _)| at);
        let lines = wrap(&text, BODY.size, Weight::Regular, wide as u16);
        let row = lines.iter().rposition(|line| line.start <= cursor).unwrap_or(0);
        let rows = (inside.h / BODY.line).max(1) as usize;
        let first = (row + 1).saturating_sub(rows).min(lines.len().saturating_sub(rows));
        sheet.clip = inside.grown(CLOSE).within(place);
        for (n, line) in lines.iter().skip(first).take(rows).enumerate() {
            let row = at(inside.x, inside.y + n as i32 * BODY.line, wide, BODY.line);
            sheet.text(row, BODY, Weight::Regular, colors::TEXT, &text[line.clone()]);
        }
        if matches!(sheet.focus(), None | Some(Tap::Write)) {
            // (spaces at the end of a row hang over it)
            let before = i32::from(width(&text[lines[row].start..cursor], BODY.size, Weight::Regular)).min(wide);
            sheet.cursor(inside.x + before, inside.y + (row - first) as i32 * BODY.line);
        }
        sheet.clip = sheet.all;
        sheet.round_icon(place.right() - LEAST - BUTTON, foot, Icon::Send, "Send message", !text.is_empty(), Tap::Send);
        sheet.first = Some(Tap::Write);
        if own.pop.is_none() {
            Self::takes_files(own, sheet, place, chat);
        }
    }

    /// Files can be dropped for this chat. The question about them is over `foot`.
    fn takes_files(own: &mut Own, sheet: &mut Sheet<'_, Tap>, foot: Box, chat: &Conversation) {
        let key = chat_key(chat.name(), chat.group().is_some());
        let strip = at(foot.x, foot.y - FILE_STRIP, foot.w, FILE_STRIP).area();
        sheet.files = Some(FilesTo { chat: own.number_of(&key), name: chat.name().to_owned().into(), strip });
    }

    // --- pages and menus -----------------------------------------------------------------------

    /// A page beside the list, longer than the window or not.
    fn other_page(&self, own: &mut Own, sheet: &mut Sheet<'_, Tap>, room: Box) {
        let narrow = room.w < PAGE_LEFT + PAGE_RIGHT + ALONE;
        let (left, right) = if narrow { (EDGE, EDGE) } else { (PAGE_LEFT, PAGE_RIGHT) };
        let (x, wide) = (room.x + left, (room.w - left - right).clamp(1, PAGE));
        sheet.clip = at(room.x, BAR, room.w, (room.h - BAR).max(0));
        sheet.scrolls = true;
        let end = pages::lay_out(self, own, sheet, x, BAR + LEAST - own.down, wide);
        own.most = (end + own.down + APART - room.h).max(0);
        own.down = own.down.min(own.most);
        (sheet.clip, sheet.scrolls) = (sheet.all, false);
        sheet.fill(at(room.x, 0, room.w, BAR), [0; 4], colors::PANEL);
        let back = room.x + WORD_PAD;
        sheet.icon(back, (BAR - BUTTON) / 2, Icon::Back, "Back", colors::QUIET, false, Tap::Back);
        let x = back + BUTTON + MENU_PAD;
        sheet.text(at(x, 0, room.right() - x - LEAST, BAR), TITLE, Weight::Bold, colors::TEXT, &pages::title(&own.page));
    }

    fn menu(&self, own: &Own, sheet: &mut Sheet<'_, Tap>, room: Box, pop: Pop) {
        let rows: Vec<(String, Tap, bool)> = match pop {
            Pop::Chat => match self.current() {
                None => vec![("Clear".into(), Tap::Clear, false)],
                Some(chat) if chat.group().is_some() => vec![
                    ("Add someone".into(), Tap::Go(Page::AddTo(chat.name().to_owned())), false),
                    ("Clear this chat".into(), Tap::Clear, false),
                ],
                Some(chat) => vec![
                    ("Compare numbers".into(), Tap::Numbers(chat.name().to_owned()), false),
                    ("Clear this chat".into(), Tap::Clear, false),
                    (format!("Remove {}", chat.name()), Tap::Remove(chat.name().to_owned()), true),
                ],
            },
            pop => pages::choices(self, pop).into_iter().map(|(name, choice, _)| (name, Tap::Choose(choice), false)).collect(),
        };
        // Under what opened it, or where there is room.
        let high = rows.len() as i32 * BUTTON + 2 * MENU_PAD;
        let wide = MENU.min(sheet.all.w);
        let opener = sheet.place_of(&if pop == Pop::Chat { Tap::More } else { Tap::Pick(pop) });
        let anchor = opener.unwrap_or(at(room.right() - LEAST - BUTTON, (BAR - BUTTON) / 2, BUTTON, BUTTON));
        let x = (anchor.right() - wide).clamp(0, (sheet.all.w - wide).max(0));
        let y = (anchor.bottom() + MENU_PAD).min(sheet.all.h - high - GAP).max(0);
        sheet.over_all(Tap::Beside);
        let menu = at(x, y, wide, high);
        sheet.fill(menu, [MENU_CORNER; 4], colors::RAISED);
        sheet.outline(menu, MENU_CORNER, colors::LINE);
        for (n, (name, tap, danger)) in rows.into_iter().enumerate() {
            let row = at(x + MENU_PAD, y + MENU_PAD + n as i32 * BUTTON, wide - 2 * MENU_PAD, BUTTON);
            let now = matches!((&tap, pop), (Tap::Choose(choice), Pop::Away | Pop::LockAfter | Pop::ClearAfter)
                if pages::choices(self, pop).iter().any(|(_, known, now)| known == choice && *now));
            if sheet.spot(row, &name, tap, Kind::Button) {
                sheet.fill(row, [MENU_ROW_CORNER; 4], colors::LINE);
            }
            let color = if danger { colors::DANGER_WORD } else { colors::TEXT };
            let weight = if now { Weight::Bold } else { Weight::Regular };
            sheet.text(at(row.x + SPACE, row.y, row.w - 2 * SPACE, BUTTON), BODY, weight, color, &name);
        }
        let _ = own;
    }

    // --- in front of the chats -------------------------------------------------------------------

    /// Alone in the window: where it starts, and how wide it is. `high`: about how high it will be.
    fn alone(sheet: &Sheet<'_, Tap>, wide: i32, high: i32) -> (i32, i32, i32) {
        let wide = wide.min(sheet.all.w - 2 * LEAST).max(1);
        ((sheet.all.w - wide) / 2, ((sheet.all.h - high) / 2).max(LEAST), wide)
    }

    /// The chats must not be seen: no name, no word of them.
    fn door_page(&self, sheet: &mut Sheet<'_, Tap>) {
        let high = |ring| self.door_from(&mut sheet.blank(), 0, ring);
        let (whole, h) = (high(true), sheet.all.h);
        let ring = whole + 2 * LEAST <= h;
        let (_, y, _) = Self::alone(sheet, ALONE, if ring { whole } else { high(false) });
        self.door_from(sheet, y, ring);
        // (only covered it keeps its size: you are back in a moment)
        sheet.alone = self.door.lock.as_ref().map(|_| around(whole));
    }

    /// From there on, with your ring or without. Where it ends.
    fn door_from(&self, sheet: &mut Sheet<'_, Tap>, mut y: i32, ring: bool) -> i32 {
        let locked = self.door.lock.is_some();
        let covered = !locked && self.door.away;
        let page = self.door.lock.as_ref().or(self.door.asks.as_ref().map(|asks| &asks.page)).filter(|_| !covered);
        let waiting = waiting(self.waiting());
        let (x, _, w) = Self::alone(sheet, ALONE, 0);
        if ring {
            let seed = self.chats.as_ref().and_then(|chats| chats.key(None)).map(|key| seed(&key)).unwrap_or_default();
            sheet.ring(x, y, RING_LARGE, seed, colors::YOU_WORD, None);
            y += RING_LARGE + APART;
        }
        let head = match (locked, covered) {
            (true, _) => "Chatty is locked",
            (_, true) => "Your chats are hidden",
            _ => "Your passphrase",
        };
        sheet.text(at(x, y, w, HEAD.line), HEAD, Weight::Bold, colors::TEXT, head);
        y += HEAD.line + MENU_PAD;
        let Some(page) = page else {
            y += sheet.paragraph(x, y, w, BODY, colors::QUIET, "Chatty is not locked. Come back to this window to see them.");
            if let Some(waiting) = waiting {
                y += sheet.paragraph(x, y, w, BODY, colors::QUIET, &waiting);
            }
            return y;
        };
        for why in &page.why {
            y += sheet.paragraph(x, y, w, BODY, if locked { colors::DANGER_WORD } else { colors::TEXT }, &displayable(why));
        }
        if let Some(waiting) = waiting {
            y += sheet.paragraph(x, y, w, BODY, colors::QUIET, &waiting);
        }
        y += EDGE;
        // (it is typed into the door itself, and only its length is known here)
        y += sheet.dots(x, y, w, "Passphrase", page.secret.chars().count(), Tap::Slot(Slot::Old));
        (sheet.first, sheet.enter) = (Some(Tap::Slot(Slot::Old)), Some(Tap::Open));
        let (said, color) = match () {
            () if page.busy => (if locked { "Opening" } else { "Checking" }, colors::QUIET),
            () => (page.said.as_str(), colors::DANGER_WORD),
        };
        if !said.is_empty() {
            y += NEAR;
            y += sheet.paragraph(x, y, w, BODY, color, &displayable(said));
        }
        let mut buttons = vec![(if locked { "Open" } else { "Go on" }, Button::Main, Tap::Open)];
        if !locked {
            buttons.push(("Cancel", Button::Word, Tap::Cancel));
        }
        y + EDGE + sheet.buttons(x, y + EDGE, w, buttons)
    }

    fn erase_page(&self, sheet: &mut Sheet<'_, Tap>) {
        sheet.alone = self.door.lock.as_ref().map(|_| around(ERASE));
        let (x, mut y, w) = Self::alone(sheet, ALONE + ALONE / 3, ERASE);
        sheet.text(at(x, y, w, HEAD.line), HEAD, Weight::Bold, colors::DANGER_WORD, "Erase your keys?");
        y += HEAD.line + GAP;
        y += sheet.paragraph(x, y, w, BODY, colors::TEXT, private::GOES) + EDGE;
        y += sheet.paragraph(x, y, w, BODY, colors::TEXT, &format!("To do it now, type: {}", private::WORD)) + GAP;
        sheet.text(at(x, y, w, NUMBERS.line), NUMBERS, Weight::Bold, colors::DANGER_WORD, self.panic.typed());
        y += NUMBERS.line + GAP;
        sheet.paragraph(x, y, w, BODY, colors::QUIET, "Any other key or a click: nothing is erased.");
    }
}
