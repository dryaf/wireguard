"""Terminal-only styling for human messages. Keep machine output on its own path."""

import os
import sys

# Match scripts/terminal.sh and the standard ANSI colors used by Ansible.
COLORS = {"info": 36, "success": 32, "warning": 33, "error": 31}


def use_color(stream):
    return (stream.isatty() and os.environ.get("TERM", "dumb") not in {"", "dumb"}
            and not os.environ.get("NO_COLOR") and os.environ.get("WG_PLAIN") != "1")


def configure_colors():
    if not use_color(sys.stdout):
        os.environ["ANSIBLE_NOCOLOR"] = "1"
    else:
        os.environ.update(ANSIBLE_COLOR_WARN="yellow", ANSIBLE_COLOR_DEPRECATE="yellow",
                          ANSIBLE_COLOR_UNREACHABLE="red", ANSIBLE_COLOR_CONSOLE_PROMPT="cyan")


def notice(text, tone="info", *, file=None, end="\n"):
    if file is None:
        file = sys.stdout
    if use_color(file):
        text = f"\033[{COLORS[tone]}m{text}\033[0m"
    print(text, file=file, end=end, flush=True)


def progress(message, tone="info"):
    """Keep interactive status out of piped output and unattended logs."""
    if sys.stderr.isatty():
        notice(message, tone, file=sys.stderr)
