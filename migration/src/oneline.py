#!/usr/bin/env python3
"""A value carried from the export file or reported by an agent (a group, agent, user or role name, a file name, a
dashboard title or ID, an index or node name, a setting's key or value, a decision ID) as the tool prints it: one
visible line. The report takes "What the tool decided for you" and "Notes" from lines of the run's log that start with
"decided by the tool:", "The tool took the recommended answer:" or "WARN": a name holding a line break must not start
a line of its own that reads as one of them. Control characters and every character Python splits lines on are written
as escapes (\\n, \\r, \\x1b, \\u2028). Standard library only; each script imports it from its own folder.

  oneline.py TEXT...    prints the words as one visible line (for the shell's lines)
"""
import sys

_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def vis(text, keep_tab=False):
    """text as one visible line (keep_tab: a tab stays, for the lines the shell splits on tabs)"""
    out = []
    for c in str(text):
        o = ord(c)
        if c == "\t" and keep_tab:
            out.append(c)
        elif o < 32 or 127 <= o < 160:
            out.append(_NAMED.get(c, "\\x%02x" % o))
        elif o in (0x2028, 0x2029):
            out.append("\\u%04x" % o)
        else:
            out.append(c)
    return "".join(out)


def print1(*args, sep=" ", end="\n", file=None, flush=False):
    """print for a step's output: what goes to the step's output (stdout or stderr) is one visible line (tabs kept);
    another file is written as print writes it"""
    if file is not None and file not in (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__):
        print(*args, sep=sep, end=end, file=file, flush=flush)
        return
    print(vis(sep.join(str(a) for a in args), keep_tab=True), end=end, file=file, flush=flush)


if __name__ == "__main__":
    print(vis(" ".join(sys.argv[1:])))
