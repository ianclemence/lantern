#!/usr/bin/env python3
"""Measure time-to-first-token vs time-to-complete for `lantern chat`
against scripts/fake_llm.py (start it first, port 11499).

Prompt-first path: with no target in the instruction and none set, a
plain question takes the conversational streamed-answer path.
Usage: scripts/stream_probe.py [path-to-lantern] [prompt]
"""
import os, pty, select, signal, sys, time

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/debug/lantern"
PROMPT = sys.argv[2] if len(sys.argv) > 2 else "explain STREAMTOKEN please"
HOME = "/tmp/opencode/lprobe2/home"
os.makedirs(HOME, exist_ok=True)

pid, fd = pty.fork()
if pid == 0:
    os.environ.update({
        "HOME": HOME, "TERM": "xterm-256color",
        "LANTERN_LLM_PROVIDER": "ollama",
        "LANTERN_LLM_BASE_URL": "http://127.0.0.1:11499/v1",
        "LANTERN_LLM_MODEL": "fake-model",
        "LANTERN_EMBED": "false",
    })
    import fcntl, termios, struct
    fcntl.ioctl(1, termios.TIOCSWINSZ, struct.pack("HHHH", 34, 110, 0, 0))
    os.execv(os.path.abspath(BIN), [BIN, "chat"])

buf = b""
def drain(seconds):
    global buf
    end = time.time() + seconds
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if fd in r:
            try: data = os.read(fd, 65536)
            except OSError: break
            if not data: break
            buf += data

drain(2.0)
t0 = time.time()
os.write(fd, PROMPT.encode() + b"\r")
t_first = t_second = t_third = None
deadline = t0 + 20
while time.time() < deadline:
    drain(0.1)
    now = time.time() - t0
    if t_first is None and b"STREAMTOKEN1" in buf: t_first = now
    if t_second is None and b"STREAMTOKEN2" in buf: t_second = now
    if t_third is None and b"STREAMTOKEN3-end" in buf: t_third = now
    if t_third is not None and now > t_third + 1.0: break

print(f"prompt: {PROMPT!r}")
print(f"time_to_first_token_s: {t_first}")
print(f"time_to_second_chunk_s: {t_second}")
print(f"time_to_complete_s: {t_third}")
if t_first is not None and t_third:
    print(f"first_token_fraction_of_total: {t_first / t_third:.2f}")
else:
    print(f"first_token_fraction_of_total: n/a (tokens not seen; tail={buf[-400:]!r})")
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
