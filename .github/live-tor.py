"""Temporary: two Chattys get Chatty's own Tor, and talk over the real network."""
import glob, json, os, queue, re, subprocess, sys, tempfile, threading, time
WIN = os.name == "nt"
exe = os.path.abspath("target/debug/chatty" + (".exe" if WIN else ""))
t = tempfile.mkdtemp()
data = os.path.join(t, "data"); os.makedirs(data)
env = dict(os.environ, XDG_DATA_HOME=data, CHATTY_NO_KEYRING="1")
if WIN: env["LOCALAPPDATA"] = data
start = time.time()
def say(*a): print(f"[{time.time()-start:6.1f}]", *a, flush=True)

runs = []
class Run:
    def __init__(s, who, *args):
        s.who, s.seen, s.q = who, [], queue.Queue()
        s.p = subprocess.Popen([exe, "--home", os.path.join(t, who), *args], env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
        runs.append(s); threading.Thread(target=s.read, daemon=True).start()
    def read(s):
        for line in s.p.stdout: s.q.put(f"({time.time()-start:.0f}) " + line.rstrip())
        s.q.put(None)
    def type(s, line): s.p.stdin.write(line + "\n"); s.p.stdin.flush()
    def expect(s, text, wait=60, since=0):
        for l in s.seen[since:]:
            if text in l: return l
        end = time.time() + wait
        while True:
            try: line = s.q.get(timeout=max(0.01, end - time.time()))
            except queue.Empty:
                for r in runs:
                    while not r.q.empty(): say("LATE", r.who, "|", str(r.q.get())[:200])
                say(f"### {s.who}: never saw {text!r}"); os._exit(1)
            if line is None: sys.exit(f"{s.who}: ended ({s.p.wait()}) before {text!r}")
            s.seen.append(line); say(s.who, "|", re.sub(r"[a-z2-7]{56}", "<onion>", line)[:200])
            if text in line: return line
    def end(s):
        s.p.stdin.close(); code = s.p.wait(60)
        while (l := s.q.get()) is not None: s.seen.append(l); say(s.who, "|", l[:200])
        return code

subprocess.run(["cargo", "+stable", "run", "--locked", "-q", "--example", "get_tor"], env=env, check=True)
say("### Tor is here")
PW = "a tall green lamp sings"
codes = {}
for who in ("alice", "bob"):
    r = Run(who, "setup")
    r.type(f"{who}\n{PW}\n{PW}\n\nn"); assert r.end() == 0
    r = Run(who, "direct", "on"); r.type(PW); r.type("yes")
    codes[who] = r.expect("chatty2.", 300).split()[-1]; assert r.end() == 0
for who, other in (("alice", "bob"), ("bob", "alice")):
    r = Run(who, "add", "--yes", codes[other]); r.type(PW); assert r.end() == 0
if sys.argv[1] == "bridge":
    config = glob.glob(os.path.join(data, "**", "pt_config.json"), recursive=True)[0]
    lines = json.load(open(config))["bridges"]["snowflake"]
    for who in ("alice", "bob"):
        open(os.path.join(t, who, "bridges.txt"), "w").write("\n".join(lines) + "\n")
    say("bridges:", len(lines), "snowflake")


def logs(who, since):
    for f in glob.glob(os.path.join(t, who, "**", "trial.log"), recursive=True):
        lines = open(f, errors="replace").read().splitlines()
        say("LOG", who, f, len(lines), "lines")
        for l in lines[since.get(who, 0):][:260]: print("   ", who, l[:260], flush=True)
def count():
    return {w: sum(len(open(f, errors="replace").read().splitlines()) for f in glob.glob(os.path.join(t, w, "**", "trial.log"), recursive=True)) for w in ("alice", "bob")}

bad = 0
for n in range(8):
    since = count(); begin = time.time()
    a = Run("alice", "chat"); a.type(PW)
    b = Run("bob", "chat"); b.type(PW)
    while time.time() - begin < 330 and not any("bob is online" in l for l in a.seen):
        try: a.seen.append(a.q.get(timeout=1) or "")
        except queue.Empty: pass
    met = any("bob is online" in l for l in a.seen)
    say(f"### round {n}: {'met after' if met else 'NOT met in'} {time.time()-begin:.0f} s")
    if not met:
        bad += 1
        for r in (a, b):
            while not r.q.empty(): r.seen.append(r.q.get() or "")
            for l in r.seen: print("   ", r.who, "|", l[:180])
        if bad <= 2: logs("alice", since); logs("bob", since)
        if bad == 3: break
    if met: time.sleep(2)
    for r in (a, b): r.type("/quit")
    for r in (a, b): r.p.wait(60)
say("### rounds that failed:", bad)
sys.exit(bad > 0)
