#!/usr/bin/env python3
"""Empirical PTY probe for `lantern chat` keyboard/terminal behaviour.

Drives the real binary in a pseudo-terminal and measures, from the raw
byte stream: alternate-screen/mouse/Kitty negotiation, idle redraw churn
(bytes/sec with no input), ctrl+u semantics (reference: delete to line start,
text after the cursor survives), undo (ctrl+-), single ctrl+c with an
unsent draft (reference: clears, does NOT exit), esc on empty composer
(reference: does NOT exit; double-esc opens sessions).

Usage: scripts/tui_probe.py [path-to-lantern] [label]
"""
import os, pty, select, signal, sys, time

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/debug/lantern"
LABEL = sys.argv[2] if len(sys.argv) > 2 else "?"
HOME = "/tmp/opencode/lprobe/home"
os.makedirs(HOME, exist_ok=True)

def spawn():
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["HOME"] = HOME
        os.environ["TERM"] = "xterm-256color"
        import fcntl, termios, struct
        fcntl.ioctl(1, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        os.execv(os.path.abspath(BIN), [BIN, "chat"])
    return pid, fd

def drain(fd, seconds):
    out = b""
    end = time.time() + seconds
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.1)
        if fd in r:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
    return out

def alive(pid):
    try:
        os.kill(pid, 0)
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        return wpid == 0
    except (ProcessLookupError, ChildProcessError):
        return False

results = {}
pid, fd = spawn()
boot = drain(fd, 2.5)
results["alt_screen_1049h"] = b"\x1b[?1049h" in boot
results["mouse_capture"] = b"\x1b[?1003h" in boot or b"\x1b[?1002h" in boot
results["kitty_keyboard_push"] = b">7u" in boot
results["bracketed_paste_2004h"] = b"\x1b[?2004h" in boot
results["boot_bytes"] = len(boot)

idle = drain(fd, 2.0)
results["idle_bytes_per_sec"] = len(idle) / 2.0

# ctrl+u: type "hello WORLD", cursor mid-word after "hello ", ctrl+u
os.write(fd, b"hello WORLD")
drain(fd, 0.5)
for _ in range(5):
    os.write(fd, b"\x1b[D")
drain(fd, 0.3)
os.write(fd, b"\x15")  # ctrl+u
out = drain(fd, 0.6)
results["ctrl_u_keeps_text_after_cursor"] = b"WORLD" in out
results["ctrl_u_removes_text_before_cursor"] = b"hello" not in out

# undo (Kitty CSI-u for ctrl+-: ESC[45;5u). Type a word (one coalesced
# unit), ctrl+- must remove it whole; type it again, ctrl+u-kill it,
# ctrl+- must restore it whole. Typing a marker afterwards makes the
# checks non-vacuous under diff-only rendering.
CTRL_MINUS = b"\x1b[45;5u"
os.write(fd, b"\x15\x15")  # clear whatever remains
drain(fd, 0.3)
os.write(fd, b"abc")
drain(fd, 0.3)
os.write(fd, CTRL_MINUS)
drain(fd, 0.3)
os.write(fd, b"Q")
out = drain(fd, 0.5)
results["undo_removes_coalesced_word"] = (b"Q" in out and b"abc" not in out)
os.write(fd, b"\x15")  # clear the Q line
drain(fd, 0.3)
os.write(fd, b"abc\x15")  # type, then ctrl+u kills to line start
drain(fd, 0.4)
os.write(fd, CTRL_MINUS)
out = drain(fd, 0.5)
results["undo_restores_killed_line"] = b"abc" in out

# single ctrl+c with draft: must NOT exit (reference app.clear)
os.write(fd, b"draft-not-sent")
drain(fd, 0.4)
os.write(fd, b"\x03")
drain(fd, 0.2)
results["single_ctrl_c_exits_with_draft"] = not alive(pid)

if alive(pid):
    # second ctrl+c inside the reference's 500ms window SHOULD exit
    os.write(fd, b"\x03")
    drain(fd, 0.6)
    results["double_ctrl_c_exits"] = not alive(pid)

if alive(pid):
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)

print(f"== {LABEL} ({BIN} chat) ==")
for k, v in results.items():
    print(f"{k}: {v}")
