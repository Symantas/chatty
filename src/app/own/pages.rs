// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The pages beside the list of chats, but not the chat itself: friends, groups and settings.
//!
//! `view` draws the bar with the title and the way back, scrolls the page if it is longer than the window, and keeps what
//! is under the bar from being used. A page only says what is on it, from `y` down, between `x` and `x + w`.

use super::*;
use crate::protocol::valid_username;
use crate::surface::text::{width, wrap};
use crate::surface::{colors, Weight};
use crate::ui::theme::*;
use crate::ui::{Button, Sheet};

mod pen;
#[cfg(test)]
mod tests;

use pen::{End, Pen, Tone};

/// What the bar says.
pub(super) fn title(page: &Page) -> String {
    match page {
        Page::Chat => String::new(),
        Page::Add => "Add a friend".into(),
        Page::Group => "Make a group".into(),
        Page::AddTo(group) => format!("Add someone to {group}"),
        Page::Compare(compare) => format!("Compare numbers with {}", compare.name),
        Page::Address { name, .. } => format!("{name} has a new address"),
        Page::Settings => "Settings".into(),
        Page::Passphrase => "Change your passphrase".into(),
        Page::Code(_) => "Recovery code".into(),
        Page::Bridges => "Bridges".into(),
        Page::Profiles => "Profiles".into(),
        Page::Guard => "Chatty Guard".into(),
    }
}

/// Lay the page out. Where it ends.
pub(super) fn lay_out(state: &State, own: &Own, sheet: &mut Sheet<'_, Tap>, x: i32, y: i32, w: i32) -> i32 {
    // Where typing goes, and what Enter does there. Without either nothing is lit until you light it: so Enter alone agrees to
    // nothing on the pages that ask.
    let (first, enter) = match own.page {
        Page::Add => (Some(Slot::Code), Some(Tap::Check)),
        Page::Group if !friends(state).is_empty() => (Some(Slot::Name), Some(Tap::MakeGroup)),
        Page::Passphrase => (Some(Slot::Old), Some(next_field(own, sheet.focus()))),
        Page::Code(Step::Ask) => (Some(Slot::Old), Some(Tap::MakeCode)),
        Page::Code(Step::Type) => (Some(Slot::Code), Some(Tap::CodeTyped)),
        Page::Bridges => (Some(Slot::Bridges), None),
        Page::Profiles => (Some(Slot::Name), Some(Tap::MakeProfile)),
        _ => (None, None),
    };
    (sheet.first, sheet.enter) = (first.map(Tap::Slot), enter);
    let mut pen = Pen { state, sheet, x, w, y };
    match &own.page {
        Page::Chat => {}
        Page::Add => add(own, &mut pen),
        Page::Group => group(own, &mut pen),
        Page::AddTo(name) => add_to(own, &mut pen, name),
        Page::Compare(what) => compare(own, &mut pen, what),
        Page::Address { name, had, new, .. } => address(own, &mut pen, name, had, new),
        Page::Settings => settings(own, &mut pen),
        Page::Passphrase => passphrase(own, &mut pen),
        Page::Code(step) => code(own, &mut pen, *step),
        Page::Bridges => bridges(own, &mut pen),
        Page::Profiles => profiles(own, &mut pen),
        Page::Guard => guard(own, &mut pen),
    }
    pen.y
}

/// Enter goes through the fields, and then does it.
fn next_field(own: &Own, focus: Option<&Tap>) -> Tap {
    let empty = |slot| own.field(slot).is_some_and(Field::is_empty);
    match focus {
        Some(Tap::Slot(Slot::Old)) if empty(Slot::New) => Tap::Slot(Slot::New),
        Some(Tap::Slot(Slot::New)) if empty(Slot::Again) => Tap::Slot(Slot::Again),
        _ => Tap::ChangePassphrase,
    }
}

/// What came of it, under what was used. Or else `usual`.
fn told(own: &Own, pen: &mut Pen<'_, '_>, usual: &str) {
    let (tone, text) = match &own.told {
        _ if own.busy() => (Tone::Quiet, "One moment ..."),
        Some(told) => (if told.wrong { Tone::Wrong } else { Tone::Quiet }, told.text.as_str()),
        None if usual.is_empty() => return,
        None => (Tone::Quiet, usual),
    };
    pen.gap(LEAST);
    pen.text(tone, text);
}

fn friends(state: &State) -> Vec<&Conversation> {
    state.list.iter().filter(|chat| chat.group().is_none()).collect()
}

// --- friends and groups ----------------------------------------------------------------

fn add(own: &Own, pen: &mut Pen<'_, '_>) {
    pen.title("1. Send your code to your friend");
    pen.gap(GAP);
    pen.text(Tone::Quiet, "Use any app you both have. The code is not secret.");
    pen.gap(GAP);
    match pen.state.chats.as_ref().and_then(|chats| chats.invite()) {
        Some(invite) => pen.line(Err(&short(&invite)), ("Copy", Button::Soft, Tap::CopyCode)),
        None => pen.text(Tone::Plain, "Your code is not ready yet. Come back to this page in a moment."),
    }
    pen.gap(APART + GAP);
    pen.title("2. Paste the code they sent you");
    pen.gap(GAP);
    pen.text(Tone::Quiet, "You compare numbers next, so you know it is really them.");
    pen.gap(GAP);
    if let Some(field) = own.field(Slot::Code) {
        pen.line(Ok((field, Slot::Code, crate::invite::PREFIX)), ("Next", Button::Main, Tap::Check));
    }
    told(own, pen, "");
    pen.gap(APART + GAP - WORD_PAD);
    pen.buttons(vec![("Make a group instead", Button::Word, Tap::Go(Page::Group))]);
}

/// How a code starts and ends: nobody reads more of it.
fn short(code: &str) -> String {
    let count = code.chars().count();
    if count <= 24 {
        return code.to_owned();
    }
    let (start, end): (String, String) = (code.chars().take(14).collect(), code.chars().skip(count - 6).collect());
    format!("{start} ... {end}")
}

fn group(own: &Own, pen: &mut Pen<'_, '_>) {
    let friends = friends(pen.state);
    if friends.is_empty() {
        pen.text(Tone::Plain, "A group is made of friends, and you have none here yet.");
        pen.gap(EDGE);
        pen.buttons(vec![("Add a friend", Button::Main, Tap::AddFirst)]);
        return;
    }
    if let Some(field) = own.field(Slot::Name) {
        pen.field_like("Group name", "friends", field, Slot::Name);
        if !field.is_empty() && !valid_username(field.text().trim()) {
            pen.gap(NEAR);
            pen.small("Up to 32 of a to z, 0 to 9 and _");
        }
    }
    pen.gap(APART);
    pen.text(Tone::Plain, "Who is in it");
    pen.gap(MENU_PAD);
    friends.into_iter().for_each(|friend| pen.choose(friend, own.members.iter().any(|member| member == friend.name())));
    pen.gap(EDGE);
    pen.buttons(vec![("Make group", Button::Main, Tap::MakeGroup)]);
    told(own, pen, "");
}

fn add_to(own: &Own, pen: &mut Pen<'_, '_>, name: &str) {
    let members = pen.state.list.iter().find(|chat| chat.group() == Some(name)).map(Conversation::recipients).unwrap_or_default();
    let mut others = friends(pen.state);
    others.retain(|friend| !members.iter().any(|member| member == friend.name()));
    if others.is_empty() {
        pen.text(Tone::Plain, "All your friends are in it already.");
        pen.gap(GAP);
        pen.buttons(vec![("Add a friend", Button::Word, Tap::AddFirst)]);
        return;
    }
    others.into_iter().for_each(|friend| pen.pick(friend, "Add", Tap::AddPerson(friend.name().to_owned())));
    told(own, pen, "");
}

fn compare(own: &Own, pen: &mut Pen<'_, '_>, what: &Compare) {
    let Compare { name, theirs, yours, code } = what;
    pen.text(Tone::Plain, &format!("Call {name} and read both numbers to each other. If {name} sees the same two, nobody is in between."));
    for (whose, number) in [(format!("{name}'s number"), theirs), ("Your number".to_owned(), yours)] {
        pen.gap(APART);
        pen.small(&whose);
        pen.gap(NEAR);
        pen.numbers(number);
    }
    pen.gap(APART + MENU_PAD);
    // Neither is the lit one, and neither looks like the way on.
    pen.buttons(vec![("They are different", Button::Soft, Tap::Different), ("They are the same", Button::Soft, Tap::Same)]);
    pen.gap(MENU_PAD);
    told(own, pen, "Not on a call now? Go back and do this later.");
    if code.is_none() && own.told.as_ref().is_some_and(|told| told.wrong) && !own.busy() {
        pen.gap(MENU_PAD);
        pen.buttons(vec![(&format!("Remove {name}"), Button::Danger, Tap::Remove(name.clone()))]);
    }
}

fn address(own: &Own, pen: &mut Pen<'_, '_>, name: &str, had: &str, new: &str) {
    pen.text(
        Tone::Plain,
        &format!("This code leads to another address than the one you have for {name}. That is so if {name} set up Chatty again."),
    );
    pen.gap(GAP);
    pen.text(Tone::Quiet, &format!("An older code has an older address. If you are not sure, ask {name} first."));
    for (which, address) in [("The one you have", had), ("The one in this code", new)] {
        pen.gap(EDGE);
        pen.small(which);
        pen.text(Tone::Plain, address);
    }
    pen.gap(APART);
    pen.buttons(vec![("Keep the one I have", Button::Soft, Tap::KeepAddress), ("Take the new one", Button::Soft, Tap::TakeAddress)]);
    told(own, pen, "");
}

// --- settings ----------------------------------------------------------------------------

/// Between two groups of the settings.
const GROUPS: i32 = 22;

fn settings(own: &Own, pen: &mut Pen<'_, '_>) {
    pen.gap(MENU_PAD - LEAST);
    if own.busy() || own.told.is_some() {
        told(own, pen, "");
        pen.gap(EDGE);
    }
    let known = own.settings.as_ref();
    pen.card(|pen| {
        pen.gap(NEAR);
        match known.map(|known| &known.guard) {
            None => pen.block("Chatty Guard", "One moment ...", None),
            Some(Guard::Off) => {
                let enable = ("Enable", Button::Main, Tap::Go(Page::Guard));
                pen.block("Chatty Guard is off", "Extra layers against spy tools and malware.", Some(enable));
            }
            Some(Guard::Partly(missing)) => {
                let missing = if missing.is_empty() { "Something is missing.".into() } else { format!("Missing: {}.", missing.join(", ")) };
                pen.block("Chatty Guard is partly on", &missing, Some(("Try again", Button::Main, Tap::Guard(true))));
                pen.buttons(vec![("Turn off", Button::Word, Tap::Guard(false))]);
            }
            Some(Guard::On(without)) => {
                let about = without.as_deref().unwrap_or("All its extra layers are on.");
                pen.block("Chatty Guard is on", about, Some(("Turn off", Button::Soft, Tap::Guard(false))));
            }
        }
        pen.gap(NEAR);
    });
    pen.gap(GROUPS);
    pen.small("Privacy");
    pen.gap(MENU_PAD + 1);
    let state = pen.state;
    pen.card(|pen| {
        pen.row("Friends can reach you", End::Switch(view::reachable(state), Tap::Reach));
        let away = away_now(state);
        pen.row("When you switch to another window", End::Choice(away_name(away), Tap::Pick(Pop::Away)));
        for (name, pop) in [("Lock when unused", Pop::LockAfter), ("Forget messages you have read", Pop::ClearAfter)] {
            pen.row(name, End::Choice(&called(pop, minutes(state, pop)), Tap::Pick(pop)));
        }
    });
    pen.gap(GROUPS);
    pen.small("Your account");
    pen.gap(MENU_PAD + 1);
    pen.card(|pen| {
        pen.row("Passphrase", End::Word("Change", Tap::Go(Page::Passphrase)));
        if let Some(known) = known {
            let make = |name| End::Word(name, Tap::Go(Page::Code(Step::Ask)));
            let code =
                known.recovery.map_or(End::Quiet("Not on this computer"), |there| make(if there { "Make a new one" } else { "Make one" }));
            pen.row("Recovery code", code);
            let bridges = if known.bridges.is_empty() { "Set up" } else { "Change" };
            pen.row("Bridges, for where Tor is blocked", End::Word(bridges, Tap::Go(Page::Bridges)));
            pen.row("Profiles", End::Word("Open", Tap::Go(Page::Profiles)));
        }
    });
    pen.gap(GROUPS);
    pen.buttons(vec![("Erase your keys from this computer", Button::Danger, Tap::Erase)]);
}

fn away_now(state: &State) -> Away {
    match (state.habits.lock_away, state.habits.cover) {
        (true, _) => Away::Lock,
        (_, true) => Away::Hide,
        _ => Away::Stay,
    }
}

fn away_name(away: Away) -> &'static str {
    match away {
        Away::Hide => "Hide the chats",
        Away::Lock => "Lock Chatty",
        Away::Stay => "Do nothing",
    }
}

/// What a time is set to. 0: never by itself.
fn minutes(state: &State, pop: Pop) -> u32 {
    let time = if pop == Pop::LockAfter { state.habits.lock_after } else { state.habits.clear_after };
    time.map_or(0, |time| u32::try_from(time.as_secs() / 60).unwrap_or(u32::MAX))
}

/// A time, as the settings say it.
fn called(pop: Pop, minutes: u32) -> String {
    match minutes {
        0 if pop == Pop::LockAfter => "Never by itself".into(),
        0 => "When it locks".into(),
        1 => "After 1 minute".into(),
        60 => "After 1 hour".into(),
        hours if hours % 60 == 0 => format!("After {} hours", hours / 60),
        minutes => format!("After {minutes} minutes"),
    }
}

/// The choices of a setting, with what each is called and whether it is the one now. Under its menu.
pub(super) fn choices(state: &State, pop: Pop) -> Vec<(String, Choice, bool)> {
    let usual = match pop {
        Pop::Chat => return vec![],
        Pop::Away => {
            let now = away_now(state);
            return [Away::Hide, Away::Lock, Away::Stay].map(|away| (away_name(away).to_owned(), Choice::Away(away), away == now)).into();
        }
        Pop::LockAfter => [10, 30, 0],
        Pop::ClearAfter => [60, 15, 0],
    };
    let now = minutes(state, pop);
    // (another time can be chosen in a terminal)
    let other = (!usual.contains(&now)).then_some(now);
    let choice = |minutes| if pop == Pop::LockAfter { Choice::LockAfter(minutes) } else { Choice::ClearAfter(minutes) };
    other.into_iter().chain(usual).map(|minutes| (called(pop, minutes), choice(minutes), minutes == now)).collect()
}

fn guard(own: &Own, pen: &mut Pen<'_, '_>) {
    let kernel = if cfg!(windows) {
        "The layer in the system's kernel is not available on Windows."
    } else {
        "A guard in the system's kernel starts with this computer, and keeps other programs out of Chatty's memory."
    };
    pen.text(Tone::Plain, "Chatty protects itself without it too. These layers come on top:");
    for layer in [
        "While it is open, Chatty looks for spy tools, and for devices that can read this computer's memory.",
        "Chatty moves to a folder that only an administrator can change, so malware can't swap it for a fake.",
        kernel,
    ] {
        pen.gap(GAP);
        pen.text(Tone::Quiet, layer);
    }
    pen.gap(APART);
    pen.title("What changes for you");
    let system = if cfg!(windows) { "Windows" } else { "Your system" };
    for change in [
        "Next to a debugger or a memory tool, Chatty locks or closes.",
        if cfg!(windows) { "" } else { "Tools that profile every program at once no longer run." },
        &format!("{system} asks for permission now, and again for each new version of Chatty."),
        "Then Chatty restarts.",
    ]
    .into_iter()
    .filter(|change| !change.is_empty())
    {
        pen.gap(GAP);
        pen.text(Tone::Quiet, change);
    }
    pen.gap(APART);
    pen.buttons(vec![("Enable", Button::Main, Tap::Guard(true)), ("Not now", Button::Word, Tap::Back)]);
    told(own, pen, "");
}

fn passphrase(own: &Own, pen: &mut Pen<'_, '_>) {
    for (name, slot, after) in
        [("The passphrase you have", Slot::Old, APART), ("New passphrase", Slot::New, EDGE), ("The new one again", Slot::Again, EDGE)]
    {
        if let Some(field) = own.field(slot) {
            pen.field(name, field, slot);
        }
        if slot == Slot::New {
            pen.gap(NEAR);
            pen.small("At least four words that don't belong together");
        }
        pen.gap(after);
    }
    pen.text(Tone::Quiet, "Nobody can reset your passphrase for you.");
    pen.gap(EDGE);
    pen.buttons(vec![("Change it", Button::Main, Tap::ChangePassphrase)]);
    told(own, pen, "");
}

fn code(own: &Own, pen: &mut Pen<'_, '_>, step: Step) {
    match step {
        Step::Ask => {
            pen.text(
                Tone::Plain,
                "With it, your key opens on this computer only. If the computer breaks, a copy of your Chatty folder opens elsewhere with \
                 the code and your passphrase.",
            );
            if own.settings.as_ref().is_some_and(|known| known.recovery == Some(true)) {
                pen.gap(GAP);
                pen.text(Tone::Quiet, "The code you have stops working once the new one counts.");
            }
            pen.gap(APART);
            if let Some(field) = own.field(Slot::Old) {
                pen.field("Your passphrase", field, Slot::Old);
            }
            pen.gap(EDGE);
            pen.buttons(vec![("Make the code", Button::Main, Tap::MakeCode)]);
        }
        Step::Show => {
            pen.text(Tone::Plain, "Write this down on paper, and keep it away from this computer. Chatty shows it only now.");
            pen.gap(APART);
            if let Some(code) = &own.code {
                pen.numbers(&Zeroizing::new(code.replace('-', " ")));
            }
            pen.gap(APART + MENU_PAD);
            pen.buttons(vec![("I wrote it down", Button::Main, Tap::Written), ("Rather not", Button::Word, Tap::Drop)]);
        }
        Step::Type => {
            pen.text(Tone::Plain, "Now type it from your paper, so that you know it is right. It counts from then on.");
            pen.gap(APART);
            if let Some(field) = own.field(Slot::Code) {
                pen.field("Recovery code", field, Slot::Code);
            }
            pen.gap(EDGE);
            pen.buttons(vec![("Done", Button::Main, Tap::CodeTyped), ("Show it again", Button::Word, Tap::ShowAgain)]);
        }
    }
    told(own, pen, "");
}

fn bridges(own: &Own, pen: &mut Pen<'_, '_>) {
    pen.text(Tone::Plain, "Only for where Tor is blocked. You get them at bridges.torproject.org.");
    pen.gap(APART);
    if let Some(field) = own.field(Slot::Bridges) {
        pen.lines("Your bridges, one on each line", field, Slot::Bridges);
    }
    pen.gap(EDGE);
    let mut buttons = vec![("Save", Button::Main, Tap::SaveBridges)];
    if own.settings.as_ref().is_some_and(|known| !known.bridges.is_empty()) {
        buttons.push(("Use none", Button::Word, Tap::NoBridges));
    }
    pen.buttons(buttons);
    told(own, pen, "They count from the next start of Chatty.");
}

fn profiles(own: &Own, pen: &mut Pen<'_, '_>) {
    pen.text(Tone::Plain, "With another profile you are someone else: with a name, passphrase, friends and address of its own.");
    pen.gap(EDGE);
    if let Some(known) = &own.settings {
        pen.row(&known.profile, End::Quiet("Open now"));
        for other in &known.others {
            pen.row(other, End::Word("Open", Tap::OpenProfile(other.clone())));
        }
    }
    pen.gap(EDGE);
    pen.text(Tone::Plain, "Name of a new one");
    pen.gap(NEAR);
    if let Some(field) = own.field(Slot::Name) {
        pen.line(Ok((field, Slot::Name, "")), ("Make", Button::Soft, Tap::MakeProfile));
    }
    told(own, pen, "");
}
