// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What goes to the window part and comes from it, and about the files that you send with it.
//!
//! The window part has seen what strangers wrote, so what it says is a stranger's word: numbers within their limits, texts of
//! a length that a person can have typed or pasted, and nothing else.

use std::path::PathBuf;

use secret_input::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use zeroize::Zeroizing;

use super::{check_server_name, place, Id, In, Malformed, Out, TorIs, Wire, KINDS, MAX_CLIPBOARD, MAX_FILE_NAME, MAX_LONG};
use crate::files::Look;
use crate::look::Rgb;
use crate::surface::{Area, FilesTo, FromWindow, Icon, Picture, Pointer, Shape, ToWindow, Weight, MAX_SHAPES, MAX_TEXT};

/// The longest side of a window, in points: more than any screen has.
pub const MAX_SIDE: u16 = 16_384;
/// The most that one [`FromWindow::Typed`] has, in bytes. (A keyboard for Chinese or Japanese gives a whole sentence at once.)
pub const MAX_TYPED: usize = 1024;

const ICONS: [Icon; 9] = [Icon::Plus, Icon::Settings, Icon::Lock, Icon::More, Icon::Attach, Icon::Send, Icon::Back, Icon::Tick, Icon::Down];

impl Out {
    fn signed(&mut self, value: i16) {
        self.port(value as u16);
    }

    fn area(&mut self, area: &Area) {
        self.signed(area.x);
        self.signed(area.y);
        self.port(area.width);
        self.port(area.height);
    }

    fn shape(&mut self, shape: &Shape) {
        match shape {
            Shape::Fill { area, radius, color } => {
                self.byte(1);
                self.area(area);
                self.fixed(radius);
                self.color(*color);
            }
            Shape::Outline { area, radius, color } => {
                self.byte(2);
                self.area(area);
                self.byte(*radius);
                self.color(*color);
            }
            Shape::Text { x, y, size, weight, color, within, text } => {
                self.byte(3);
                self.signed(*x);
                self.signed(*y);
                self.byte(*size);
                self.byte((*weight == Weight::Bold).into());
                self.color(*color);
                self.area(within);
                self.bytes(text.as_bytes());
            }
            Shape::Icon { area, icon, color } => {
                self.byte(4);
                self.area(area);
                self.byte(place(&ICONS, icon));
                self.color(*color);
            }
            Shape::Ring { area, seed, color, lines } => {
                self.byte(5);
                self.area(area);
                self.fixed(seed);
                self.color(*color);
                self.byte(lines.is_some().into());
                if let Some(lines) = lines {
                    self.color(*lines);
                }
            }
            Shape::Cursor { x, y, height } => {
                self.byte(6);
                self.signed(*x);
                self.signed(*y);
                self.byte(*height);
            }
        }
    }

    fn color(&mut self, (red, green, blue): Rgb) {
        self.fixed(&[red, green, blue]);
    }

    pub(super) fn look(&mut self, look: &Look) {
        let (which, size) = match look {
            Look::NoPhoto => (0, 0),
            Look::TooLarge => (1, 0),
            Look::Unreadable => (2, 0),
            Look::Cleaned(kind, size) => (3 + place(&KINDS, kind), *size),
        };
        self.byte(which);
        self.long(size);
    }
}

impl In<'_> {
    fn signed(&mut self) -> Result<i16, Malformed> {
        self.port().map(|value| value as i16)
    }

    fn side(&mut self) -> Result<u16, Malformed> {
        self.port().and_then(|side| if side <= MAX_SIDE { Ok(side) } else { Err(Malformed) })
    }

    fn area(&mut self) -> Result<Area, Malformed> {
        Ok(Area { x: self.signed()?, y: self.signed()?, width: self.port()?, height: self.port()? })
    }

    fn color(&mut self) -> Result<Rgb, Malformed> {
        self.fixed().map(|[red, green, blue]| (red, green, blue))
    }

    fn secret(&mut self, max: usize) -> Result<Zeroizing<String>, Malformed> {
        self.text(max).map(|text| Zeroizing::new(text.to_owned()))
    }

    fn shape(&mut self) -> Result<Shape, Malformed> {
        Ok(match self.byte()? {
            1 => Shape::Fill { area: self.area()?, radius: self.fixed()?, color: self.color()? },
            2 => Shape::Outline { area: self.area()?, radius: self.byte()?, color: self.color()? },
            3 => Shape::Text {
                x: self.signed()?,
                y: self.signed()?,
                size: self.byte()?,
                weight: if self.yes()? { Weight::Bold } else { Weight::Regular },
                color: self.color()?,
                within: self.area()?,
                text: self.secret(MAX_TEXT)?,
            },
            4 => Shape::Icon { area: self.area()?, icon: *ICONS.get(usize::from(self.byte()?)).ok_or(Malformed)?, color: self.color()? },
            5 => {
                let (area, seed, color) = (self.area()?, self.fixed()?, self.color()?);
                Shape::Ring { area, seed, color, lines: if self.yes()? { Some(self.color()?) } else { None } }
            }
            6 => Shape::Cursor { x: self.signed()?, y: self.signed()?, height: self.byte()? },
            _ => return Err(Malformed),
        })
    }

    pub(super) fn look(&mut self) -> Result<Look, Malformed> {
        Ok(match (self.byte()?, self.long()?) {
            (0, 0) => Look::NoPhoto,
            (1, 0) => Look::TooLarge,
            (2, 0) => Look::Unreadable,
            (which @ 3.., size) => Look::Cleaned(*KINDS.get(usize::from(which - 3)).ok_or(Malformed)?, size),
            _ => return Err(Malformed),
        })
    }

    /// The name of a file, without any folder.
    fn file_name(&mut self) -> Result<String, Malformed> {
        let name = self.text(MAX_FILE_NAME)?;
        let plain = !name.is_empty() && !name.contains(['/', '\\']) && !name.chars().any(char::is_control);
        plain.then(|| name.to_owned()).ok_or(Malformed)
    }
}

impl Wire for ToWindow {
    /// A picture of a window as high as any screen, full of text, has less than half of that.
    const MAX: usize = MAX_LONG;

    fn kind(&self) -> u8 {
        match self {
            ToWindow::Show(_) => 1,
            ToWindow::Wipe => 2,
            ToWindow::PickFile => 3,
            ToWindow::Copy(_) => 4,
            ToWindow::Alive => 5,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            ToWindow::Show(Picture { number, width, height, shapes, files, alone }) => {
                out.number(*number);
                out.port(*width);
                out.port(*height);
                out.list(shapes, Out::shape);
                out.byte(files.is_some().into());
                if let Some(FilesTo { chat, name, strip }) = files {
                    out.number(*chat);
                    out.bytes(name.as_bytes());
                    out.area(strip);
                }
                out.byte(alone.is_some().into());
                if let Some(high) = alone {
                    out.port(*high);
                }
            }
            ToWindow::Copy(text) => out.bytes(text.as_bytes()),
            ToWindow::Wipe | ToWindow::PickFile | ToWindow::Alive => {}
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => {
                let (number, width, height) = (body.number()?, body.side()?, body.side()?);
                let shapes: Vec<Shape> = body.list(In::shape)?;
                if shapes.len() > MAX_SHAPES {
                    return Err(Malformed);
                }
                let files = match body.yes()? {
                    true => Some(FilesTo { chat: body.number()?, name: body.secret(MAX_TEXT)?, strip: body.area()? }),
                    false => None,
                };
                let alone = if body.yes()? { Some(body.side()?) } else { None };
                ToWindow::Show(Picture { number, width, height, shapes, files, alone })
            }
            2 => ToWindow::Wipe,
            3 => ToWindow::PickFile,
            4 => ToWindow::Copy(body.secret(MAX_CLIPBOARD)?),
            5 => ToWindow::Alive,
            _ => return Err(Malformed),
        })
    }
}

/// The keys that have no letter, but for `F1` and so on.
const KEYS: [KeyCode; 15] = [
    KeyCode::Enter,
    KeyCode::Tab,
    KeyCode::BackTab,
    KeyCode::Backspace,
    KeyCode::Delete,
    KeyCode::Insert,
    KeyCode::Esc,
    KeyCode::Left,
    KeyCode::Right,
    KeyCode::Up,
    KeyCode::Down,
    KeyCode::Home,
    KeyCode::End,
    KeyCode::PageUp,
    KeyCode::PageDown,
];
const FIRST_F: u8 = 100;
const LETTER: u8 = 200;
const MODIFIERS: [KeyModifiers; 3] = [KeyModifiers::SHIFT, KeyModifiers::ALT, KeyModifiers::CONTROL];

fn write_key(key: &KeyEvent, out: &mut Out) {
    let (which, letter) = match key.code {
        KeyCode::Char(letter) => (LETTER, letter),
        KeyCode::F(number) => (FIRST_F + number.min(24), '\0'),
        other => (place(&KEYS, &other), '\0'),
    };
    out.byte(which);
    out.number(letter.into());
    out.byte((0..).zip(MODIFIERS).filter(|(_, held)| key.modifiers.contains(*held)).map(|(bit, _)| 1 << bit).sum());
    out.byte((key.kind == KeyEventKind::Release).into());
}

fn read_key(body: &mut In<'_>) -> Result<KeyEvent, Malformed> {
    let (which, letter) = (body.byte()?, char::from_u32(body.number()?).ok_or(Malformed)?);
    let code = match (which, letter) {
        (LETTER, letter) if !letter.is_control() => KeyCode::Char(letter),
        (101..=124, '\0') => KeyCode::F(which - FIRST_F),
        (which, '\0') => *KEYS.get(usize::from(which)).ok_or(Malformed)?,
        _ => return Err(Malformed),
    };
    let held = body.byte()?;
    if held >= 1 << MODIFIERS.len() {
        return Err(Malformed);
    }
    let modifiers = (0..).zip(MODIFIERS).filter(|(bit, _)| held & (1 << bit) != 0).fold(KeyModifiers::NONE, |all, (_, one)| all | one);
    let kind = if body.yes()? { KeyEventKind::Release } else { KeyEventKind::Press };
    Ok(KeyEvent { code, modifiers, kind })
}

impl Wire for FromWindow {
    const MAX: usize = MAX_CLIPBOARD + 4;

    fn kind(&self) -> u8 {
        match self {
            FromWindow::Size { .. } => 1,
            FromWindow::Key(_) => 2,
            FromWindow::Typed(_) => 3,
            FromWindow::Pasted(_) => 4,
            FromWindow::Pointer { .. } => 5,
            FromWindow::Front(_) => 6,
            FromWindow::Closed => 7,
            FromWindow::Shown(_) => 8,
            FromWindow::Wiped => 9,
            FromWindow::Alive => 10,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            FromWindow::Size { width, height } => {
                out.port(*width);
                out.port(*height);
            }
            FromWindow::Key(key) => write_key(key, out),
            FromWindow::Typed(text) | FromWindow::Pasted(text) => out.bytes(text.as_bytes()),
            FromWindow::Pointer { what, x, y } => {
                let (which, wheel) = match what {
                    Pointer::Moved => (0, 0),
                    Pointer::Pressed => (1, 0),
                    Pointer::Released => (2, 0),
                    Pointer::Left => (3, 0),
                    Pointer::Wheel(points) => (4, *points),
                };
                out.byte(which);
                out.signed(wheel);
                out.signed(*x);
                out.signed(*y);
            }
            FromWindow::Front(yes) => out.byte((*yes).into()),
            FromWindow::Shown(number) => out.number(*number),
            FromWindow::Closed | FromWindow::Wiped | FromWindow::Alive => {}
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => FromWindow::Size { width: body.side()?, height: body.side()? },
            2 => FromWindow::Key(read_key(body)?),
            3 => {
                let text = body.text(MAX_TYPED)?;
                if text.is_empty() || text.chars().any(char::is_control) {
                    return Err(Malformed);
                }
                FromWindow::Typed(Zeroizing::new(text.to_owned()))
            }
            4 => FromWindow::Pasted(body.secret(MAX_CLIPBOARD)?),
            5 => {
                let what = match (body.byte()?, body.signed()?) {
                    (0, 0) => Pointer::Moved,
                    (1, 0) => Pointer::Pressed,
                    (2, 0) => Pointer::Released,
                    (3, 0) => Pointer::Left,
                    (4, points) => Pointer::Wheel(points),
                    _ => return Err(Malformed),
                };
                FromWindow::Pointer { what, x: body.signed()?, y: body.signed()? }
            }
            6 => FromWindow::Front(body.yes()?),
            7 => FromWindow::Closed,
            8 => FromWindow::Shown(body.number()?),
            9 => FromWindow::Wiped,
            10 => FromWindow::Alive,
            _ => return Err(Malformed),
        })
    }
}

/// The window part to the launcher, about one file at a time: each [`Pick`](WindowAsks::Pick) and
/// [`Dropped`](WindowAsks::Dropped) gets one answer, the others none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowAsks {
    /// Let the person pick a file.
    Pick,
    /// This one was dropped on the window, for the chat with `to`. Only one on a drive of this computer is opened: a path to
    /// another computer would be a way out for whoever is in the window part. The launcher asks the person itself.
    Dropped { path: PathBuf, to: String },
    /// The person said yes to the file, for this chat: the number from [`FilesTo`], as it was when its question opened.
    Send { id: Id, chat: u32 },
    /// Or no. Also when the window locks while the question is there.
    Leave { id: Id },
    /// The person clicked, or pressed Enter, with a mouse or keyboard of this computer. It comes before what the key holder
    /// hears of that. The launcher starts nothing for a button without it.
    Used,
}

impl Wire for WindowAsks {
    fn kind(&self) -> u8 {
        match self {
            WindowAsks::Pick => 1,
            WindowAsks::Dropped { .. } => 2,
            WindowAsks::Send { .. } => 3,
            WindowAsks::Leave { .. } => 4,
            WindowAsks::Used => 5,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            WindowAsks::Pick | WindowAsks::Used => {}
            WindowAsks::Dropped { path, to } => {
                out.path(path);
                out.words(to);
            }
            WindowAsks::Send { id, chat } => {
                out.number(*id);
                out.number(*chat);
            }
            WindowAsks::Leave { id } => out.number(*id),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => WindowAsks::Pick,
            2 => WindowAsks::Dropped { path: body.path()?, to: body.words()? },
            3 => WindowAsks::Send { id: body.number()?, chat: body.number()? },
            4 => WindowAsks::Leave { id: body.number()? },
            5 => WindowAsks::Used,
            _ => return Err(Malformed),
        })
    }
}

/// The launcher to the window part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowGets {
    /// Ask the person whether to send this. [`Look::Cleaned`]: a photo, and what it says about them is taken out. Anything
    /// else goes as it is, with all that may be hidden in it. `agreed`: they said yes to the launcher already, so the window
    /// asks nothing and answers with [`Send`](WindowAsks::Send) at once.
    File { id: Id, name: String, size: u64, look: Look, agreed: bool },
    /// The person picked none.
    Nothing,
    /// The file can't be sent.
    Refused { why: String },
    /// Something the person has to know, until they close it.
    Warning { why: String },
    /// Chatty has ended. The window shows why, and goes when the person closes it.
    Over { why: String },
}

impl Wire for WindowGets {
    fn kind(&self) -> u8 {
        match self {
            WindowGets::File { .. } => 1,
            WindowGets::Nothing => 2,
            WindowGets::Refused { .. } => 3,
            WindowGets::Warning { .. } => 4,
            WindowGets::Over { .. } => 5,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            WindowGets::File { id, name, size, look, agreed } => {
                out.number(*id);
                out.bytes(name.as_bytes());
                out.long(*size);
                out.look(look);
                out.yes(*agreed);
            }
            WindowGets::Nothing => {}
            WindowGets::Refused { why } | WindowGets::Warning { why } | WindowGets::Over { why } => out.words(why),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => WindowGets::File {
                id: body.number()?,
                name: body.file_name()?,
                size: body.long()?,
                look: body.look()?,
                agreed: body.yes()?,
            },
            2 => WindowGets::Nothing,
            3 => WindowGets::Refused { why: body.words()? },
            4 => WindowGets::Warning { why: body.words()? },
            5 => WindowGets::Over { why: body.words()? },
            _ => return Err(Malformed),
        })
    }
}

/// The launcher to the key holder: the person said yes to this file, in the window. The part that handles files has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmed {
    pub id: Id,
    pub chat: u32,
    pub name: String,
    pub size: u64,
    /// What the person was told about it.
    pub look: Look,
}

impl Wire for Confirmed {
    fn kind(&self) -> u8 {
        1
    }

    fn write(&self, out: &mut Out) {
        out.number(self.id);
        out.number(self.chat);
        out.bytes(self.name.as_bytes());
        out.long(self.size);
        out.look(&self.look);
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        if kind != 1 {
            return Err(Malformed);
        }
        Ok(Confirmed { id: body.number()?, chat: body.number()?, name: body.file_name()?, size: body.long()?, look: body.look()? })
    }
}

/// The launcher to the part that handles files, about the ones that you are asked about in the window. Each gets one
/// [`FromFiles`](super::FromFiles). The key holder can't have any of them before [`Checks::Give`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checks {
    /// Here it is, open. What is it?
    Look { id: Id },
    /// You said yes: the key holder may read it.
    Give { id: Id },
    /// You said no: close it.
    Close { id: Id },
}

impl Wire for Checks {
    fn kind(&self) -> u8 {
        match self {
            Checks::Look { .. } => 1,
            Checks::Give { .. } => 2,
            Checks::Close { .. } => 3,
        }
    }

    fn hands_over(&self) -> bool {
        matches!(self, Checks::Look { .. })
    }

    fn write(&self, out: &mut Out) {
        let (Checks::Look { id } | Checks::Give { id } | Checks::Close { id }) = self;
        out.number(*id);
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        let id = body.number()?;
        Ok(match kind {
            1 => Checks::Look { id },
            2 => Checks::Give { id },
            3 => Checks::Close { id },
            _ => return Err(Malformed),
        })
    }
}

/// The key holder to the launcher: what a button starts, as a Chatty of its own, and what the first run needs. The command is the
/// launcher's own, so nothing here names a program or an option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartAsks {
    /// What Chatty Guard needs an administrator for, on or off.
    Guard(bool),
    /// Another profile, in a window of its own. `new`: make it first.
    Profile { name: String, new: bool },
    /// What the first run needs other programs for.
    Setup(SetupAsks),
}

/// The programs that Chatty starts before a chat has begun. With a window, the key holder can start none of them: they would have
/// its limits, and end at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupAsks {
    /// Install this Chatty for you.
    Install,
    /// Get Chatty's own Tor. `asked`: you know of it, so without a Tor to get it through it may come straight from torproject.org.
    GetTor { asked: bool },
    /// Run Tor for a moment, for the address whose keys are in the inbox of this Chatty folder.
    Address { home: PathBuf, port: u16 },
}

impl Wire for StartAsks {
    fn kind(&self) -> u8 {
        match self {
            StartAsks::Guard(_) => 1,
            StartAsks::Profile { .. } => 2,
            StartAsks::Setup(SetupAsks::Install) => 3,
            StartAsks::Setup(SetupAsks::GetTor { .. }) => 4,
            StartAsks::Setup(SetupAsks::Address { .. }) => 5,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            StartAsks::Guard(on) => out.byte((*on).into()),
            StartAsks::Profile { name, new } => {
                out.bytes(name.as_bytes());
                out.byte((*new).into());
            }
            StartAsks::Setup(SetupAsks::Install) => {}
            StartAsks::Setup(SetupAsks::GetTor { asked }) => out.byte((*asked).into()),
            StartAsks::Setup(SetupAsks::Address { home, port }) => {
                out.path(home);
                out.port(*port);
            }
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => StartAsks::Guard(body.yes()?),
            2 => {
                let name = body.text(MAX_FILE_NAME)?;
                // (the default one has no name to give, but can be opened, too)
                if name != crate::profiles::DEFAULT {
                    crate::profiles::check_name(name).map_err(|_| Malformed)?;
                }
                StartAsks::Profile { name: name.to_owned(), new: body.yes()? }
            }
            3 => StartAsks::Setup(SetupAsks::Install),
            4 => StartAsks::Setup(SetupAsks::GetTor { asked: body.yes()? }),
            5 => StartAsks::Setup(SetupAsks::Address { home: body.path()?, port: body.port()? }),
            _ => return Err(Malformed),
        })
    }
}

/// What came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartSays {
    /// It is done. `restarts`: Chatty's program is somewhere else now. Once this chat has ended, the launcher starts that one.
    Done { restarts: bool },
    /// It is not, and why: you said no to Windows, for one.
    Not { why: String },
    /// Your address on Tor, and which Tor made it.
    Address { address: String, tor: TorIs },
}

impl Wire for StartSays {
    fn kind(&self) -> u8 {
        match self {
            StartSays::Done { .. } => 1,
            StartSays::Not { .. } => 2,
            StartSays::Address { .. } => 3,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            StartSays::Done { restarts } => out.byte((*restarts).into()),
            StartSays::Not { why } => out.words(why),
            StartSays::Address { address, tor } => {
                out.bytes(address.as_bytes());
                tor.write(out);
            }
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        match kind {
            1 => Ok(StartSays::Done { restarts: body.yes()? }),
            2 => Ok(StartSays::Not { why: body.words()? }),
            3 => {
                let address = body.text(crate::protocol::MAX_SERVER_NAME)?;
                check_server_name("host", address).map_err(|_| Malformed)?;
                Ok(StartSays::Address { address: address.to_owned(), tor: TorIs::read(body)? })
            }
            _ => Err(Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn again<M: Wire + PartialEq + std::fmt::Debug>(message: M) {
        let bytes = message.encode();
        assert_eq!(M::decode(&bytes).as_ref(), Ok(&message));
        assert_eq!(M::decode(&bytes[..bytes.len() - 1]), Err(Malformed));
        assert_eq!(M::decode(&[&bytes[..], &[0]].concat()), Err(Malformed));
    }

    #[test]
    fn a_picture_and_what_you_do_come_as_they_were() {
        let (area, color) = (Area { x: -3, y: i16::MAX, width: u16::MAX, height: 0 }, (1, 2, 255));
        let text = |text: &str| Shape::Text {
            x: i16::MIN,
            y: 4,
            size: 14,
            weight: Weight::Bold,
            color,
            within: area,
            text: Zeroizing::new(text.into()),
        };
        let mut shapes = vec![
            Shape::Fill { area, radius: [1, 2, 3, 4], color },
            Shape::Outline { area, radius: 9, color },
            text("ąčę 😀"),
            text(""),
            Shape::Ring { area, seed: [7; 8], color, lines: None },
            Shape::Ring { area, seed: [0; 8], color, lines: Some((3, 2, 1)) },
            Shape::Cursor { x: 1, y: -1, height: 20 },
        ];
        shapes.extend(ICONS.map(|icon| Shape::Icon { area, icon, color }));
        let files = Some(FilesTo { chat: 7, name: Zeroizing::new("bob".into()), strip: area });
        again(ToWindow::Show(Picture { number: u32::MAX, width: 900, height: 0, shapes, files, alone: Some(410) }));
        again(ToWindow::Show(Picture::default()));
        again(ToWindow::Wipe);
        again(ToWindow::PickFile);
        again(ToWindow::Copy(Zeroizing::new("chatty3.x".into())));
        again(ToWindow::Alive);
        let codes = KEYS.into_iter().chain((1..=24).map(KeyCode::F)).chain(['l', 'Ž'].map(KeyCode::Char));
        for code in codes {
            again(FromWindow::Key(KeyEvent::new(code, KeyModifiers::NONE)));
            let modifiers = KeyModifiers::ALT | KeyModifiers::CONTROL;
            again(FromWindow::Key(KeyEvent { code, modifiers, kind: KeyEventKind::Release }));
        }
        for what in [Pointer::Moved, Pointer::Pressed, Pointer::Released, Pointer::Left, Pointer::Wheel(-120)] {
            again(FromWindow::Pointer { what, x: -1, y: 5 });
        }
        again(FromWindow::Typed(Zeroizing::new("ž".into())));
        again(FromWindow::Pasted(Zeroizing::new("two\nlines".into())));
        again(FromWindow::Size { width: MAX_SIDE, height: 0 });
        again(FromWindow::Shown(9));
        [FromWindow::Closed, FromWindow::Wiped, FromWindow::Alive, FromWindow::Front(true)].into_iter().for_each(again);
    }

    #[test]
    fn what_no_window_says_is_refused() {
        let refused = |message: FromWindow| assert_eq!(FromWindow::decode(&message.encode()), Err(Malformed), "{message:?}");
        refused(FromWindow::Size { width: MAX_SIDE + 1, height: 1 });
        refused(FromWindow::Key(KeyEvent::new(KeyCode::Char('\u{1b}'), KeyModifiers::NONE)));
        refused(FromWindow::Key(KeyEvent::new(KeyCode::F(0), KeyModifiers::NONE)));
        for typed in ["", "a\nb", "\u{7f}", &"a".repeat(MAX_TYPED + 1)] {
            refused(FromWindow::Typed(Zeroizing::new(typed.into())));
        }
        let cursor = Shape::Cursor { x: 0, y: 0, height: 0 };
        let many = |count| ToWindow::Show(Picture { shapes: vec![cursor.clone(); count], ..Picture::default() });
        again(many(MAX_SHAPES));
        assert_eq!(ToWindow::decode(&many(MAX_SHAPES + 1).encode()), Err(Malformed));
    }

    #[test]
    fn a_file_has_a_name_and_no_folder() {
        let file = |name: &str| Confirmed { id: 1, chat: 2, name: name.into(), size: 3, look: Look::NoPhoto };
        again(file("me and you.jpg"));
        for name in ["", "../x", "C:\\x", "a\nb", &"a".repeat(256)] {
            assert_eq!(Confirmed::decode(&file(name).encode()), Err(Malformed), "{name:?}");
        }
    }

    #[test]
    fn what_is_to_be_started_is_never_an_option_or_a_path() {
        let profile = |name: &str| StartAsks::Profile { name: name.into(), new: true };
        [profile("work"), profile("default"), StartAsks::Guard(true), StartAsks::Guard(false)].into_iter().for_each(again);
        let home = std::env::temp_dir();
        let steps = [SetupAsks::Install, SetupAsks::GetTor { asked: true }, SetupAsks::Address { home, port: 7878 }];
        steps.into_iter().map(StartAsks::Setup).for_each(again);
        for name in ["", "--home", "-x", "a b", "..", "a\\b", "a\"b", "Work"] {
            assert_eq!(StartAsks::decode(&profile(name).encode()), Err(Malformed), "{name:?}");
        }
    }
}
