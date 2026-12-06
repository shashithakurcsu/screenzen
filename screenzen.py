#!/usr/bin/python3
"""
ScreenZen - block distracting websites on macOS (Safari especially).

Two layers of blocking:
  1. A root LaunchDaemon (`enforce`) keeps blocked domains in /etc/hosts and
     re-applies them every few seconds if they are edited away.
  2. A per-user LaunchAgent (`safari-watch`) checks open tabs in Safari, Chrome,
     Brave and Edge and redirects any tab on a blocked site to the pause page. This also covers
     subdomains and cases where /etc/hosts is bypassed (e.g. iCloud Private Relay).

Unblocking or removing a site requires passing a typing challenge: typing
random words accurately for several minutes (default 5) of active typing.
"""
import argparse
import json
import os
import random
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlparse

INSTALL_DIR = "/usr/local/screenzen"
CONFIG = os.environ.get("SCREENZEN_CONFIG", os.path.join(INSTALL_DIR, "config.json"))
# Drop-box so non-admin `screenzen add` works: anyone can write requests here
# (mode 1733, sticky), and the root enforcer merges them. It can only ADD sites.
QUEUE_DIR = os.environ.get("SCREENZEN_QUEUE", os.path.join(INSTALL_DIR, "queue"))
HOSTS = os.environ.get("SCREENZEN_HOSTS", "/etc/hosts")
BLOCK_PAGE = "file://" + INSTALL_DIR + "/blocked.html"
BEGIN = "# >>> screenzen (managed automatically - edits are reverted) >>>"
END = "# <<< screenzen <<<"
# /etc/hosts has no wildcards, so block the common subdomains explicitly.
# The Safari watcher matches every subdomain regardless.
SUBDOMAINS = ["", "www.", "m.", "mobile.", "web.", "touch.", "app.", "i.", "old.", "new.", "api."]
DEFAULTS = {
    "blocked": [],
    "unblocked_until": {},          # domain (or "*") -> unix timestamp
    "challenge_seconds": 300,       # active typing time required
    "min_accuracy": 0.95,           # per line, or the line doesn't count
    "default_unblock_minutes": 15,
    "max_unblock_minutes": 30,
}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")

GREEN, RED, DIM, BOLD, CYAN, YELLOW, RESET = (
    "\033[32m", "\033[41;97m", "\033[2m", "\033[1m", "\033[36m", "\033[33m", "\033[0m")


# ---------------------------------------------------------------- config ----

def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG) as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    cfg["unblocked_until"] = dict(cfg.get("unblocked_until") or {})
    cfg["blocked"] = list(cfg.get("blocked") or [])
    return cfg


def save_config(cfg):
    d = os.path.dirname(CONFIG)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".config.")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, CONFIG)


def normalize_domain(s):
    orig = s
    s = s.strip().lower()
    if "://" not in s:
        s = "http://" + s
    host = urlparse(s).hostname or ""
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not DOMAIN_RE.match(host):
        raise ValueError("not a valid domain: %r" % orig)
    return host


def active_blocked(cfg, now=None):
    now = time.time() if now is None else now
    until = cfg["unblocked_until"]
    if until.get("*", 0) > now:
        return set()
    return {d for d in cfg["blocked"] if until.get(d, 0) <= now}


def host_is_blocked(host, blocked):
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in blocked)


# ----------------------------------------------------------------- hosts ----

def hosts_section(domains):
    if not domains:
        return ""
    lines = [BEGIN]
    for d in sorted(domains):
        for p in SUBDOMAINS:
            lines.append("0.0.0.0 %s%s" % (p, d))
            lines.append(":: %s%s" % (p, d))
    lines.append(END)
    return "\n".join(lines) + "\n"


OUR_LINE = re.compile(r"^(0\.0\.0\.0|::) [a-z0-9.-]+$")


def strip_section(text):
    """Remove our block. Only lines we generate are dropped, so a hand-edited
    file with a missing END marker never loses the user's own entries."""
    out, inside = [], False
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if s == BEGIN:
            inside = True
        elif inside and s == END:
            inside = False
        elif inside and OUR_LINE.match(s):
            pass
        else:
            inside = False
            out.append(line)
    return "".join(out)


def write_hosts(domains):
    """Make /etc/hosts contain exactly our section for `domains`. True if changed."""
    with open(HOSTS) as f:
        current = f.read()
    base = strip_section(current)
    if base and not base.endswith("\n"):
        base += "\n"
    new = base + hosts_section(domains)
    if new == current:
        return False
    d = os.path.dirname(HOSTS)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".hosts.screenzen.")
    with os.fdopen(fd, "w") as f:
        f.write(new)
    os.chmod(tmp, 0o644)
    os.replace(tmp, HOSTS)
    return True


def flush_dns():
    subprocess.call(["dscacheutil", "-flushcache"], stderr=subprocess.DEVNULL)
    subprocess.call(["killall", "-HUP", "mDNSResponder"], stderr=subprocess.DEVNULL)


def apply_now(cfg):
    if write_hosts(active_blocked(cfg)):
        flush_dns()
        log("hosts updated")


_last_log = [None]


def log(msg, dedup=False):
    """Write a log line. dedup=True suppresses repeats of the same message."""
    if dedup and msg == _last_log[0]:
        return
    _last_log[0] = msg
    sys.stderr.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    sys.stderr.flush()


# ------------------------------------------------------- daemon: enforce ----

def read_queue_file(path):
    """Read a user-supplied file safely as root: no symlinks, no FIFOs/devices
    (O_NONBLOCK + fstat), and a size cap."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        return os.read(fd, 10000).decode("utf-8", "ignore")
    finally:
        os.close(fd)


def process_queue(cfg):
    """Merge add-requests dropped by non-admin `screenzen add`. Only ever adds.
    Returns True if cfg changed."""
    try:
        names = os.listdir(QUEUE_DIR)
    except OSError:
        return False
    changed, added, now = False, [], time.time()
    for name in names[:100]:
        path = os.path.join(QUEUE_DIR, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if name.startswith("."):            # still being written by the client
            if now - st.st_mtime > 60:      # ...or abandoned
                _try_remove(path)
            continue
        if stat.S_ISDIR(st.st_mode):
            continue
        text = ""
        try:
            text = read_queue_file(path)
        except OSError:
            pass
        _try_remove(path)
        for item in text.split()[:200]:
            try:
                d = normalize_domain(item)
            except ValueError:
                continue
            if d not in cfg["blocked"]:
                cfg["blocked"].append(d)
                added.append(d)
                changed = True
            if cfg["unblocked_until"].pop(d, None) is not None:
                changed = True              # adding also ends a temporary unblock
    if changed:
        cfg["blocked"].sort()
        save_config(cfg)
        log("added from queue: %s" % (", ".join(added) or "(re-blocked)"))
    return changed


def _try_remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def console_uid():
    """UID of the user logged in at the screen, or None at the login window."""
    try:
        uid = os.stat("/dev/console").st_uid
    except OSError:
        return None
    return uid if uid != 0 else None


AGENT_PLIST = "/Library/LaunchAgents/com.screenzen.safari.plist"


def ensure_agent_loaded():
    """The Safari watcher runs as the user, who could `launchctl bootout` it
    without a password. Put it back if that happens."""
    uid = console_uid()
    if uid is None or not os.path.exists(AGENT_PLIST):
        return
    target = "gui/%d/com.screenzen.safari" % uid
    if subprocess.call(["launchctl", "print", target],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        subprocess.call(["launchctl", "bootstrap", "gui/%d" % uid, AGENT_PLIST],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log("safari watcher was not loaded - reloaded it")


def cmd_enforce(_args):
    log("enforcer started")
    cfg, tick = None, 0
    while True:
        try:
            cfg = load_config()             # keep the last good one if this fails
        except Exception as e:
            log("config unreadable, using last good copy: %r" % e, dedup=True)
        if cfg is not None:
            for step in (process_queue, prune_expired, apply_now):
                try:
                    step(cfg)
                except Exception as e:      # one failing step must not stop the others
                    log("error in %s: %r" % (step.__name__, e), dedup=True)
        if tick % 6 == 0:                   # every ~30s
            try:
                ensure_agent_loaded()
            except Exception as e:
                log("error in ensure_agent_loaded: %r" % e, dedup=True)
        tick += 1
        time.sleep(5)


def prune_expired(cfg):
    now = time.time()
    expired = [k for k, v in cfg["unblocked_until"].items() if v <= now]
    if expired:
        for k in expired:
            del cfg["unblocked_until"][k]
        save_config(cfg)
        log("unblock expired: %s" % ", ".join(expired))


# -------------------------------------------------- agent: safari-watch ----

# Browsers whose tabs we can read and redirect via Apple Events. Firefox has no
# scripting support; it is still covered by the /etc/hosts layer.
BROWSERS = ["Safari", "Google Chrome", "Brave Browser", "Microsoft Edge"]

# Long-lived poller: one osascript process prints the URLs of every tab in every
# running browser as a JSON line every 1.5s. Spawning osascript costs ~35ms CPU
# each time, so reusing one process keeps the watcher near 0% CPU. It exits after
# a bounded number of polls so any slow leak in the scripting bridge can't build
# up; the Python side restarts it. `.running()` never launches a browser.
POLLER_JXA = '''
ObjC.import("Foundation");
var stdout = $.NSFileHandle.fileHandleWithStandardOutput;
function emit(s) { stdout.writeData($(s + "\\n").dataUsingEncoding($.NSUTF8StringEncoding)); }
var names = %s, apps = {};
names.forEach(function (n) { try { apps[n] = Application(n); } catch (e) {} });  // skip if not installed
for (var i = 0; i < %d; i++) {
  var out = {tabs: {}, errors: {}};
  for (var n in apps) {
    try { if (apps[n].running()) out.tabs[n] = apps[n].windows.tabs.url(); }
    catch (e) { out.errors[n] = String(e); }
  }
  emit(JSON.stringify(out));
  delay(%s);
}
'''
POLL_SECONDS = 1.5
POLLS_PER_PROCESS = 1200   # ~30 minutes, then restart

# Redirect every tab in `app` currently showing `url`. Values arrive via argv, so
# no URL content is ever spliced into script source. Matching by URL (not by
# window index) avoids hitting the wrong tab when window order changes.
REDIRECT_JXA = '''
function run(argv) {
  var app = Application(argv[0]), target = argv[1], page = argv[2];
  if (!app.running()) return;
  app.windows().forEach(function (w) {
    w.tabs().forEach(function (t) { try { if (t.url() === target) t.url = page; } catch (e) {} });
  });
}
'''


def redirect_tab(app, url, host):
    page = BLOCK_PAGE + "?site=" + quote(host, safe="")
    subprocess.run(["osascript", "-l", "JavaScript", "-e", REDIRECT_JXA, app, url, page],
                   capture_output=True, timeout=15)


def start_poller():
    src = POLLER_JXA % (json.dumps(BROWSERS), POLLS_PER_PROCESS, POLL_SECONDS)
    return subprocess.Popen(["osascript", "-l", "JavaScript", "-e", src],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            stdin=subprocess.DEVNULL)


def stop(proc):
    if proc and proc.poll() is None:
        proc.kill()
    if proc:
        proc.wait()
        proc.stdout.close()


def cmd_safari_watch(_args):
    # Log to the user's own Library rather than shared /tmp.
    try:
        logdir = os.path.expanduser("~/Library/Logs")
        os.makedirs(logdir, exist_ok=True)
        sys.stderr = open(os.path.join(logdir, "screenzen-safari.log"), "a")
    except OSError:
        pass
    log("browser watcher started (%s)" % ", ".join(BROWSERS))
    proc = None
    while True:
        try:
            if proc is None or proc.poll() is not None:
                stop(proc)
                proc = start_poller()
            # Watchdog: if the poller goes silent (e.g. stuck on a permission
            # prompt), kill and restart it rather than blocking forever.
            ready, _, _ = select.select([proc.stdout], [], [], 30)
            if not ready:
                log("poller silent for 30s - restarting", dedup=True)
                stop(proc)
                proc = None
                continue
            line = proc.stdout.readline()
            if not line:
                continue                      # process exited; restarted above
            data = json.loads(line.decode("utf-8", "ignore"))
            for app, err in sorted(data.get("errors", {}).items()):
                log("%s error: %s (allow python3 to control %s in System Settings > "
                    "Privacy & Security > Automation)" % (app, err, app), dedup=True)
            blocked = active_blocked(load_config())
            if not blocked:
                continue
            for app, windows in data.get("tabs", {}).items():
                seen = set()
                for window in (windows or []):
                    for url in (window or []):
                        if not isinstance(url, str) or url in seen:
                            continue
                        seen.add(url)
                        host = urlparse(url).hostname
                        if host_is_blocked(host, blocked):
                            redirect_tab(app, url, host)
                            log("blocked %s in %s" % (host, app))
        except Exception as e:
            log("error: %r" % e, dedup=True)
            time.sleep(POLL_SECONDS)


# ------------------------------------------------------ typing challenge ----

FALLBACK_WORDS = """time person year way day thing man world life hand part child eye woman place work
week case point government company number group problem fact river mountain garden window
yellow purple silver bridge candle forest island market pencil rabbit shadow thunder violin
whisper anchor basket blanket castle desert engine feather harbor jacket lantern meadow
orange pepper quarter saddle ticket velvet wagon zipper copper marble planet rocket""".split()


def load_words():
    try:
        with open("/usr/share/dict/words") as f:
            words = [w.strip() for w in f if re.match(r"^[a-z]{3,8}$", w.strip())]
        if len(words) > 1000:
            return words
    except OSError:
        pass
    return FALLBACK_WORDS


def make_line(words, width):
    limit = max(30, min(width - 4, 72))
    out = []
    while True:
        w = random.choice(words)
        if len(" ".join(out + [w])) > limit:
            return " ".join(out)
        out.append(w)


def edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def accuracy(target, typed):
    if not target:
        return 0.0
    return max(0.0, 1 - edit_distance(target, typed) / float(len(target)))


def render_typed(target, typed):
    out = []
    for i, c in enumerate(typed):
        ok = i < len(target) and target[i] == c
        out.append((GREEN if ok else RED) + c + RESET)
    return "".join(out)


def typing_challenge(cfg, purpose):
    import termios
    import tty

    if not sys.stdin.isatty():
        sys.exit("The typing challenge needs an interactive terminal.")
    need = float(cfg["challenge_seconds"])
    min_acc = float(cfg["min_accuracy"])
    words = load_words()
    try:
        width = os.get_terminal_size().columns
    except OSError:
        width = 80

    print("\n%s== Typing challenge ==%s  (%s)" % (BOLD, RESET, purpose))
    print("Type each line exactly and press Enter. You need %d:%02d of active typing."
          % (need // 60, need % 60))
    print("Rules: lines under %d%% accuracy don't count, pasting is rejected," % (min_acc * 100))
    print("and pauses longer than 2 seconds aren't counted. Ctrl-C to give up.\n")
    try:
        input("Press Enter to begin... ")
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled. The site stays blocked.")
        return False

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    done = 0.0
    lines = 0
    # After Ctrl-Z / fg the shell may have reset the terminal; re-enter cbreak.
    old_cont = signal.signal(signal.SIGCONT, lambda *_: tty.setcbreak(fd))
    try:
        tty.setcbreak(fd)  # keystroke-at-a-time, no echo; Ctrl-C still works
        while done < need:
            target = make_line(words, width)
            left = need - done
            print("%s[%d:%02d left · %d lines done]%s" % (CYAN, left // 60, left % 60, lines, RESET))
            print("  " + BOLD + target + RESET)
            sys.stdout.write("  ")
            sys.stdout.flush()
            typed, line_time, last, pasted = [], 0.0, None, False
            while True:
                data = os.read(fd, 1024).decode("utf-8", "ignore")
                now = time.monotonic()
                if last is not None:
                    line_time += min(now - last, 2.0)
                last = now
                if data.startswith("\x1b"):
                    continue                      # arrow keys etc.
                if len(data) > 3:
                    pasted = True                 # a burst of characters = paste
                submit = False
                out = []
                for ch in data:
                    if ch in "\r\n":
                        submit = True
                        break
                    elif ch in "\x7f\x08":
                        if typed:
                            typed.pop()
                            out.append("\b \b")
                    elif ch == "\x15":            # Ctrl-U
                        typed = []
                        out.append("\r\033[K  ")
                    elif ch.isprintable() and len(typed) < len(target) + 5:
                        i = len(typed)
                        typed.append(ch)
                        out.append(render_typed(target[i:i + 1], ch))
                sys.stdout.write("".join(out))
                sys.stdout.flush()
                if submit and typed:
                    break
            text = "".join(typed)
            acc = accuracy(target, text)
            wpm = (len(text) / 5.0) / (line_time / 60.0) if line_time > 0 else 9999
            print()
            if pasted:
                print("  %sPaste detected - line rejected.%s\n" % (YELLOW, RESET))
            elif wpm > 200:
                print("  %sToo fast to be real (%d wpm) - line rejected.%s\n" % (YELLOW, wpm, RESET))
            elif acc < min_acc:
                print("  %sAccuracy %d%% - line rejected.%s\n" % (YELLOW, acc * 100, RESET))
            else:
                done += line_time
                lines += 1
                print("  %s✓ %d%% accurate, %d wpm%s\n" % (DIM, acc * 100, wpm, RESET))
    except KeyboardInterrupt:
        print("\n\nGave up. The site stays blocked. Good call, probably.")
        return False
    finally:
        signal.signal(signal.SIGCONT, old_cont)
        termios.tcflush(fd, termios.TCIFLUSH)   # leftover keys can't answer the next prompt
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    print("%sChallenge complete (%d lines).%s" % (GREEN, lines, RESET))
    return True


def confirm(question):
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except (KeyboardInterrupt, EOFError):
        print()
        return False


# --------------------------------------------------------------- commands ----

def require_root():
    if os.geteuid() != 0 and "SCREENZEN_CONFIG" not in os.environ:
        sys.exit("This needs admin rights. Run:  sudo screenzen " + " ".join(sys.argv[1:]))


def parse_domains(items):
    out = []
    for s in items:
        try:
            out.append(normalize_domain(s))
        except ValueError as e:
            sys.exit(str(e))
    return out


def fmt_left(secs):
    secs = int(secs)
    return "%dm %02ds" % (secs // 60, secs % 60)


def cmd_status(_args):
    cfg = load_config()
    now = time.time()
    until = cfg["unblocked_until"]
    if not cfg["blocked"]:
        print("No sites blocked yet. Add some:  screenzen add youtube.com")
        return
    if until.get("*", 0) > now:
        print("%sEVERYTHING unblocked for %s%s" % (YELLOW, fmt_left(until["*"] - now), RESET))
    print("Blocked sites:")
    for d in sorted(cfg["blocked"]):
        if until.get(d, 0) > now:
            print("  %s%-30s unblocked, %s left%s" % (YELLOW, d, fmt_left(until[d] - now), RESET))
        else:
            print("  %-30s blocked" % d)


def cmd_add(args):
    domains = parse_domains(args.domains)
    if os.geteuid() != 0 and "SCREENZEN_CONFIG" not in os.environ:
        # No admin needed: hand the request to the root enforcer via the drop-box.
        fd, tmp = tempfile.mkstemp(dir=QUEUE_DIR, prefix=".add.")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(domains) + "\n")
        # Rename only when complete, so the enforcer never reads a partial file.
        os.rename(tmp, os.path.join(QUEUE_DIR, os.path.basename(tmp)[1:]))
        print("Blocking %s - takes effect within 5 seconds." % ", ".join(domains))
        return
    cfg = load_config()
    added = []
    for d in domains:
        if d not in cfg["blocked"]:
            cfg["blocked"].append(d)
            added.append(d)
        cfg["unblocked_until"].pop(d, None)
    cfg["blocked"].sort()
    save_config(cfg)
    if os.geteuid() == 0:
        apply_now(cfg)
    print("Blocked: %s" % (", ".join(added) if added else "(already blocked)"))


def cmd_remove(args):
    require_root()
    cfg = load_config()
    domains = [d for d in parse_domains(args.domains) if d in cfg["blocked"]]
    if not domains:
        sys.exit("None of those are on the block list.")
    print("Removing %s from the block list PERMANENTLY." % ", ".join(domains))
    if not typing_challenge(cfg, "remove " + ", ".join(domains)):
        return
    if not confirm("Still want to permanently unblock %s?" % ", ".join(domains)):
        print("Kept blocked.")
        return
    cfg = load_config()
    cfg["blocked"] = [d for d in cfg["blocked"] if d not in domains]
    for d in domains:
        cfg["unblocked_until"].pop(d, None)
    save_config(cfg)
    if os.geteuid() == 0:
        apply_now(cfg)
    print("Removed.")


def cmd_unblock(args):
    require_root()
    cfg = load_config()
    if args.site == "all":
        key = "*"
        label = "ALL sites"
    else:
        key = parse_domains([args.site])[0]
        if key not in cfg["blocked"]:
            sys.exit("%s isn't blocked." % key)
        label = key
    minutes = args.minutes or cfg["default_unblock_minutes"]
    minutes = max(1, min(int(minutes), int(cfg["max_unblock_minutes"])))
    print("Temporarily unblock %s for %d minutes." % (label, minutes))
    if not typing_challenge(cfg, "unblock %s for %d min" % (label, minutes)):
        return
    if not confirm("Unblock %s for %d minutes now?" % (label, minutes)):
        print("Kept blocked.")
        return
    cfg = load_config()
    cfg["unblocked_until"][key] = time.time() + minutes * 60
    save_config(cfg)
    if os.geteuid() == 0:
        apply_now(cfg)
    print("%s unblocked until %s. It re-blocks automatically."
          % (label, time.strftime("%H:%M", time.localtime(cfg["unblocked_until"][key]))))
    print("Tip: Safari may need a reload (Cmd-R) to pick it up.")


def cmd_relock(_args):
    require_root()
    cfg = load_config()
    cfg["unblocked_until"] = {}
    save_config(cfg)
    if os.geteuid() == 0:
        apply_now(cfg)
    print("All temporary unblocks cancelled. Everything is blocked again.")


def cmd_uninstall(args):
    require_root()
    cfg = load_config()
    print("Uninstalling ScreenZen completely.")
    if not typing_challenge(cfg, "uninstall ScreenZen"):
        return
    if not confirm("Really uninstall ScreenZen?"):
        return
    uid = os.environ.get("SUDO_UID") or str(os.getuid())
    subprocess.call(["launchctl", "bootout", "system/com.screenzen.enforcer"], stderr=subprocess.DEVNULL)
    subprocess.call(["launchctl", "bootout", "gui/%s/com.screenzen.safari" % uid], stderr=subprocess.DEVNULL)
    for p in ("/Library/LaunchDaemons/com.screenzen.enforcer.plist",
              "/Library/LaunchAgents/com.screenzen.safari.plist",
              "/usr/local/bin/screenzen"):
        try:
            os.remove(p)
        except OSError:
            pass
    write_hosts(set())
    flush_dns()
    subprocess.call(["rm", "-rf", INSTALL_DIR])
    print("ScreenZen uninstalled.")


def main():
    ap = argparse.ArgumentParser(prog="screenzen", description="Block distracting websites.")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status", help="show blocked sites (default)").set_defaults(fn=cmd_status)
    p = sub.add_parser("add", help="block sites (no sudo, no challenge)")
    p.add_argument("domains", nargs="+")
    p.set_defaults(fn=cmd_add)
    p = sub.add_parser("remove", help="permanently unblock sites (typing challenge)")
    p.add_argument("domains", nargs="+")
    p.set_defaults(fn=cmd_remove)
    p = sub.add_parser("unblock", help="temporarily unblock a site or 'all' (typing challenge)")
    p.add_argument("site")
    p.add_argument("-m", "--minutes", type=int)
    p.set_defaults(fn=cmd_unblock)
    sub.add_parser("relock", help="cancel all temporary unblocks now").set_defaults(fn=cmd_relock)
    sub.add_parser("uninstall", help="remove ScreenZen (typing challenge)").set_defaults(fn=cmd_uninstall)
    sub.add_parser("enforce", help=argparse.SUPPRESS).set_defaults(fn=cmd_enforce)
    sub.add_parser("safari-watch", help=argparse.SUPPRESS).set_defaults(fn=cmd_safari_watch)
    args = ap.parse_args()
    getattr(args, "fn", cmd_status)(args)


if __name__ == "__main__":
    main()
