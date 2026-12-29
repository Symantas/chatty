// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What goes on beside the chat in Chatty's own window: the whole way from a key to what is sent.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use secret_input::{KeyCode, KeyEvent, KeyModifiers};
use tokio::sync::{mpsc, Notify, Semaphore};

use super::*;
use crate::app::ChatApp;
use crate::surface::{FromWindow, ToWindow};
use crate::ui::tests::words;
use crate::ui::window::tests::{window, Seen};

/// Friends who can be reached, and a switch for them, as slowly as the test wants.
struct Slow {
    client: FakeClient,
    /// Whoever is written to has to be connected with first.
    hidden: AtomicBool,
    dial: Semaphore,
    dialing: AtomicUsize,
    turn: Semaphore,
    turning: AtomicUsize,
}

impl Slow {
    fn new(client: FakeClient) -> Slow {
        let (none, still) = (|| AtomicUsize::new(0), || Semaphore::new(0));
        Slow { client, hidden: AtomicBool::new(false), dial: still(), dialing: none(), turn: still(), turning: none() }
    }
}

impl Messenger for Slow {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        self.client.send(conversation, text)
    }

    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>> {
        self.client.send_file(conversation, file, progress)
    }

    fn to_dial(&self, conversation: &Conversation) -> Vec<String> {
        if self.hidden.load(Ordering::SeqCst) {
            conversation.recipients()
        } else {
            vec![]
        }
    }

    fn reach<'a>(&'a self, _: &'a Conversation) -> BoxFuture<'a, ()> {
        Box::pin(async {
            if self.hidden.load(Ordering::SeqCst) {
                self.dialing.fetch_add(1, Ordering::SeqCst);
                self.dial.acquire().await.unwrap().forget();
            }
        })
    }
}

impl Appear for Slow {
    fn appear(&self, online: bool) -> BoxFuture<'_, std::result::Result<String, String>> {
        Box::pin(async move {
            self.turning.fetch_add(1, Ordering::SeqCst);
            self.turn.acquire().await.unwrap().forget();
            Ok(format!("reached: {online}"))
        })
    }
}

/// alice in Chatty's own window, with bob's chat open.
struct Live {
    app: Arc<ChatApp>,
    slow: Arc<Slow>,
    seen: Arc<Seen>,
    happens: mpsc::Sender<FromWindow>,
    files: mpsc::Sender<crate::parts::files::Chosen>,
    /// The connection.
    ends: Arc<Notify>,
    keeper: MemoryKeeper,
}

async fn until(what: impl Fn() -> bool) {
    let since = Instant::now();
    while !what() {
        assert!(since.elapsed() < Duration::from_secs(30), "it never came");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Let everything go as far as it can by itself.
async fn settled() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

impl Live {
    async fn key(&self, code: KeyCode, modifiers: KeyModifiers) {
        self.happens.send(FromWindow::Key(KeyEvent::new(code, modifiers))).await.unwrap();
    }

    async fn write(&self, text: &str) {
        self.happens.send(FromWindow::Typed(text.to_owned().into())).await.unwrap();
        until(|| self.app.boxed() == text).await;
        self.key(KeyCode::Enter, KeyModifiers::NONE).await;
        until(|| self.app.boxed().is_empty()).await;
    }

    async fn lock(&self) {
        self.key(KeyCode::Char('l'), KeyModifiers::CONTROL).await;
        until(|| *self.app.locks().borrow()).await;
        settled().await;
    }

    async fn unlock(&self) {
        until(|| self.shows("Chatty is locked")).await;
        self.happens.send(FromWindow::Typed(String::from_utf8(PW.to_vec()).unwrap().into())).await.unwrap();
        self.key(KeyCode::Enter, KeyModifiers::NONE).await;
        until(|| !*self.app.locks().borrow()).await;
    }

    fn shows(&self, text: &str) -> bool {
        self.seen.picture().is_some_and(|picture| words(&picture).contains(text))
    }

    /// Whether this message is there, and still waits.
    fn waits(&self, text: &str) -> bool {
        self.shows(text) && self.shows("waiting")
    }

    fn sent(&self) -> Vec<String> {
        self.slow.client.sent.lock().unwrap().iter().map(|(_, _, text)| text.clone()).collect()
    }
}

/// Chat in a window as `test` says, until it is closed.
fn live(client: FakeClient, test: impl AsyncFnOnce(&Live)) {
    let (sh, keeper) = with_keyring();
    let slow = Arc::new(Slow::new(client));
    let state = sh.shell.state.clone();
    *state.current.lock().unwrap() = Some(Conversation::Direct("bob".into()));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (window, seen, happens) = window((960, 640));
        let app = Arc::new(ChatApp::in_window("Chatty", window));
        let me = sh.store.public_key().unwrap();
        let shown = Arc::downgrade(&app);
        let opened = move |_: &Arc<KeyStore>, identity: &Identity| shown.upgrade().unwrap().unseal(identity).map_err(|e| e.to_string());
        let stores = sh.shell.stores.clone();
        app.open_with(opens_for(move || stores(), me, opened));
        let stores = sh.shell.stores.clone();
        app.unseal(&stores().unlock(PW).unwrap()).unwrap();
        app.attach(state.clone());
        app.start();
        let screen: Arc<dyn Screen> = app.clone();
        let stores = sh.shell.stores.clone();
        let shell = ChatShell::new(slow.clone(), state, screen.clone(), MAX_FILE_SIZE)
            .for_app(true)
            .for_window(true)
            .with_presence(slow.clone())
            .with_stores(move || stores());
        let (files, chosen) = mpsc::channel(4);
        let ends = Arc::new(Notify::new());
        let live = Live { app: app.clone(), slow, seen: seen.clone(), happens, files, ends: ends.clone(), keeper };
        // The window does as it is told.
        let answers = async {
            let mut heard = 0;
            loop {
                let answer = seen.sent.lock().unwrap().get(heard).map(|what| match what {
                    ToWindow::Show(picture) => Some(FromWindow::Shown(picture.number)),
                    ToWindow::Wipe => Some(FromWindow::Wiped),
                    _ => None,
                });
                match answer {
                    Some(answer) => {
                        heard += 1;
                        if let Some(answer) = answer {
                            let _ = live.happens.send(answer).await;
                        }
                    }
                    None => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
        };
        let chat = async {
            let ends = async move { ends.notified().await };
            converse(&screen, Some(&app), &shell, ends, Some(chosen)).await;
            shell.close().await;
        };
        let test = async {
            test(&live).await;
            let _ = live.happens.send(FromWindow::Closed).await;
        };
        tokio::select! {
            _ = answers => {}
            _ = async { tokio::join!(chat, test) } => {}
            () = tokio::time::sleep(Duration::from_secs(60)) => panic!("the chat hangs"),
        }
        app.close().await;
    });
}

#[test]
fn the_chat_goes_on_while_the_switch_for_friends_is_slow() {
    live(FakeClient::default(), async |live| {
        live.app.ask(Act::Reach(false));
        until(|| live.slow.turning.load(Ordering::SeqCst) == 1).await;
        live.write("see you there").await;
        until(|| live.waits("see you there")).await;
        // Something else is answered meanwhile.
        live.app.ask(Act::Numbers("nobody".into()));
        until(|| live.shows("You have no contact called nobody.")).await;
        assert!(live.sent().is_empty(), "it is sent once the switch is done");
        live.slow.turn.add_permits(1);
        until(|| live.sent() == ["see you there"]).await;
        until(|| live.shows("see you there") && !live.shows("waiting")).await;
    });
}

#[test]
fn nothing_is_done_while_chatty_is_locked_and_messages_go_out_afterwards() {
    live(FakeClient::default(), async |live| {
        live.app.ask(Act::Reach(false));
        until(|| live.slow.turning.load(Ordering::SeqCst) == 1).await;
        live.app.ask(Act::Reach(true)); // this one waits for the first
        live.write("first").await;
        live.write("second").await;
        live.lock().await;
        live.slow.turn.add_permits(2);
        settled().await;
        assert!(live.sent().is_empty(), "{:?}", live.sent());
        live.unlock().await;
        until(|| live.sent() == ["first", "second"]).await;
        assert_eq!(live.slow.turning.load(Ordering::SeqCst), 1, "the lock dropped it");
    });
}

#[test]
fn a_message_that_waits_for_a_connection_is_not_sent_while_chatty_is_locked() {
    live(FakeClient::default(), async |live| {
        live.slow.hidden.store(true, Ordering::SeqCst);
        live.write("are you there").await;
        until(|| live.slow.dialing.load(Ordering::SeqCst) == 1 && live.waits("are you there")).await;
        live.lock().await;
        live.slow.dial.add_permits(1);
        settled().await;
        assert!(live.sent().is_empty());
        live.slow.dial.add_permits(1);
        live.unlock().await;
        until(|| live.sent() == ["are you there"]).await;
    });
}

#[test]
fn a_lock_drops_a_code_on_the_screen_whatever_else_goes_on() {
    live(FakeClient::default(), async |live| {
        let kept = || live.keeper.0.lock().unwrap().len();
        let before = kept();
        live.app.ask(Act::NewCode(typed(PW)));
        until(|| kept() == before + 1 && live.shows("I wrote it down")).await;
        live.app.ask(Act::Reach(false));
        until(|| live.slow.turning.load(Ordering::SeqCst) == 1).await;
        live.lock().await;
        until(|| kept() == before).await;
        assert_eq!(live.slow.turning.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn a_message_that_was_not_sent_goes_back_into_the_box() {
    live(FakeClient { fail: Some("bob is offline".into()), ..FakeClient::default() }, async |live| {
        live.happens.send(FromWindow::Typed("hello".to_owned().into())).await.unwrap();
        until(|| live.app.boxed() == "hello").await;
        live.key(KeyCode::Enter, KeyModifiers::NONE).await;
        until(|| live.shows("Not sent: bob is offline.") && live.app.boxed() == "hello").await;
        assert!(!live.shows("waiting"));
    });
}

#[test]
fn once_disconnected_messages_stay_in_the_box_and_a_file_says_that_it_was_not_sent() {
    live(FakeClient::default(), async |live| {
        live.app.ask(Act::Reach(false));
        until(|| live.slow.turning.load(Ordering::SeqCst) == 1).await;
        live.write("one").await;
        live.write("two").await;
        live.ends.notify_one();
        until(|| live.app.boxed() == "one two").await;
        until(|| live.shows("Chatty is disconnected.")).await;
        live.key(KeyCode::Enter, KeyModifiers::NONE).await;
        settled().await;
        until(|| live.app.boxed() == "one two").await;
        let file = Err(crate::files::FileError("unused".into()));
        live.files.send(crate::parts::files::Chosen { chat: 0, file, as_is: false }).await.unwrap();
        until(|| live.shows("not sent: Chatty is disconnected")).await;
        assert!(live.sent().is_empty());
    });
}

#[test]
fn what_you_wrote_just_before_you_leave_is_still_sent() {
    let sent = Arc::new(Mutex::new(vec![]));
    let after = sent.clone();
    live(FakeClient::default(), async |live| {
        live.slow.hidden.store(true, Ordering::SeqCst);
        live.write("bye").await;
        until(|| live.slow.dialing.load(Ordering::SeqCst) == 1).await;
        live.happens.send(FromWindow::Closed).await.unwrap();
        live.app.left().await;
        settled().await;
        live.slow.dial.add_permits(1);
        until(|| live.sent() == ["bye"]).await;
        *after.lock().unwrap() = live.sent();
    });
    assert_eq!(*sent.lock().unwrap(), ["bye"]);
}

#[test]
fn closing_the_window_ends_the_start_too() {
    let sh = in_window();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (window, _seen, happens) = window((960, 640));
        let app = Arc::new(ChatApp::in_window("Chatty", window));
        let screen: Arc<dyn Screen> = app.clone();
        app.start();
        // Whatever it waits for, and what comes after that is not begun.
        let (waits, begun) = (Notify::new(), AtomicBool::new(false));
        let starting = async {
            waits.notify_one();
            std::future::pending::<()>().await
        };
        let closes = async {
            waits.notified().await;
            happens.send(FromWindow::Closed).await.unwrap();
        };
        let (ended, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(30), unless_left(Some(&app), starting)), closes);
        assert_eq!(ended, Ok(None));
        let later = async { begun.store(true, Ordering::SeqCst) };
        assert!(unless_left(Some(&app), later).await.is_none() && !begun.load(Ordering::SeqCst));

        let identity = store_at(&sh.store.home).unlock(PW).unwrap();
        let signer = Arc::new(Signer::new(Helper::new(&identity, SystemTime::now())));
        let said = Mutex::new(vec![]);
        let doing = |what: &str| said.lock().unwrap().push(what.to_owned());
        let start =
            chat_direct_on(&screen, Some(app), true, own_inbox(), sh.store.clone(), (signer, Arc::default()), 1 << 20, None, &doing);
        assert!(start.await.is_ok(), "you closed it: that is no failure");
        assert!(!said.lock().unwrap().iter().any(|what| what == "Starting Tor"));
    });
}
