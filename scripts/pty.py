"""Types into a program on a real terminal. Usage: pty.py PROGRAM ARGS... < script

Each script line is "send TEXT", "paste TEXT", "want TEXT", "never TEXT" or "size W H".
"""
import fcntl, os, pty, re, select, struct, sys, termios, time

steps = [l.rstrip("\n").split(" ", 1) for l in sys.stdin if l.strip()]
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execvp(sys.argv[1], sys.argv[1:])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 90, 0, 0))
raw, bad = b"", 0

def pump(t):
    global raw
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try: d = os.read(fd, 65536)
            except OSError: return False
            if not d: return False
            raw += d
    return True

def screen():  # each frame starts with "cursor home"
    s = raw.decode(errors="replace").split("\x1b[H")[-1]
    return re.sub(r"\x1b\[[?0-9;]*[a-zA-Z]", "", s).replace("\r", "")

for op, arg in steps:
    if op == "send": os.write(fd, arg.encode().decode("unicode_escape").encode("latin1")); pump(0.15)
    elif op == "paste": os.write(fd, b"\x1b[200~" + arg.encode() + b"\x1b[201~"); pump(0.15)
    elif op == "want":
        end = time.time() + 6
        while arg not in screen() and time.time() < end and pump(0.1): pass
        if arg not in screen(): bad += 1; print("MISSING", arg, "\n" + screen())
    elif op == "never" and arg in screen(): bad += 1; print("SHOWN", arg)
    elif op == "print": print(screen())
os.close(fd)
sys.exit(bad)
