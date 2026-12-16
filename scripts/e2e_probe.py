#!/usr/bin/env python3
import os, pty, select, signal, sys, time
BIN = sys.argv[1] if len(sys.argv) > 1 else "target/debug/lantern"
BIN_ABS = os.path.abspath(BIN)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(BIN_ABS)))
HOME = "/tmp/opencode/lprobe3/home"; os.makedirs(HOME, exist_ok=True)
pid, fd = pty.fork()
if pid == 0:
    os.environ.update({"HOME": HOME, "TERM": "xterm-256color",
        "LANTERN_LLM_PROVIDER": "ollama",
        "LANTERN_LLM_BASE_URL": "http://127.0.0.1:11499/v1",
        "LANTERN_LLM_MODEL": "fake-model", "LANTERN_EMBED": "false"})
    import fcntl, termios, struct
    fcntl.ioctl(1, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 110, 0, 0))
    os.chdir(ROOT)
    os.execv(BIN_ABS, [BIN, "chat"])
buf = b""
def drain(s):
    global buf
    end = time.time() + s
    while time.time() < end:
        r,_,_ = select.select([fd],[],[],0.05)
        if fd in r:
            try: d = os.read(fd, 65536)
            except OSError: break
            if not d: break
            buf += d
def send(b, wait=0.7):
    os.write(fd, b); drain(wait)
drain(2.0)
import re as _re
def flat():
    t = buf.decode("utf-8", "replace")
    t = _re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", t)
    return t
marks = {}
def mark(name, needle):
    marks[name] = needle
# 1. one-Enter /help dispatch (palette completion + dispatch same press)
send(b"/help\r", 1.0)
send(b"\x1b", 0.5)  # close help overlay
mark("one_enter_help_dispatches", "active key bindings")  # /hotkeys content is separate; help panel instead:
marks["one_enter_help_dispatches"] = "scroll"
# 2. !bash with output
send(b"!echo hello-from-shell\r", 1.5)
mark("bang_echo_runs", "hello-from-shell")
# 3. @file suggestion then Enter inserts path
send(b"look at @Cargo.t", 0.8)
send(b"\r", 0.6)   # confirm suggestion (appends path, no submit)
mark("at_file_suggestion_listed", "files")
mark("at_file_inserted", "Cargo.toml")
send(b"\x15", 0.3) # ctrl+u clear line start..cursor
# 4. plain prompt, no setup: fixed pipeline, streamed reply
send(b"/auto off\r", 0.8)
send(b"review the security posture of example.com\r", 14.0)
mark("prompt_flow_streams_tokens", "STREAMTOKEN1")
mark("prompt_flow_completed_text", "STREAMTOKEN3-end")
f = flat()
for k, v in marks.items():
    print(f"{k}: {v in f if isinstance(v, str) else v}")
open("/tmp/opencode/e2e_out.bin","wb").write(buf)
os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)
