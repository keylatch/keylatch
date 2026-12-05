#!/usr/bin/env python3
"""Run a command on a pseudo-terminal and answer its prompts.

Usage: pty_answer.py PATTERN=REPLY [PATTERN=REPLY ...] -- COMMAND [ARGS ...]

Each PATTERN is a regular expression. The first time the command's output
matches it, REPLY and a newline are typed. A pattern is used once, in the
order given. The command's output is copied to stdout (carriage returns
dropped) and its exit status is the script's. The run fails after
PTY_ANSWER_TIMEOUT seconds (default 60).

The end-to-end onboarding test uses it for the commands that need a person at
a terminal: policy allow and the launcher offer of setup agent. It is not part
of keylatch.
"""
import os
import pty
import re
import select
import sys
import time


def main(argv):
    if "--" not in argv:
        print("usage: pty_answer.py PATTERN=REPLY ... -- COMMAND ...", file=sys.stderr)
        return 2
    cut = argv.index("--")
    pairs = []
    for item in argv[:cut]:
        pattern, _, reply = item.partition("=")
        pairs.append([re.compile(pattern), reply, False])
    command = argv[cut + 1:]
    deadline = time.monotonic() + float(os.environ.get("PTY_ANSWER_TIMEOUT", "60"))

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)

    seen = ""
    while True:
        if time.monotonic() > deadline:
            os.kill(pid, 9)
            print("pty_answer: timed out; output so far:\n" + seen, file=sys.stderr)
            return 124
        ready, _, _ = select.select([fd], [], [], 0.2)
        if not ready:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        text = data.decode("utf-8", "replace").replace("\r", "")
        sys.stdout.write(text)
        sys.stdout.flush()
        seen += text
        for pair in pairs:
            if not pair[2] and pair[0].search(seen):
                pair[2] = True
                os.write(fd, (pair[1] + "\n").encode())
                seen = ""
                break
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
