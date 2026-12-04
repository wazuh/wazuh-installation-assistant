#!/usr/bin/env python3
"""refpack.py: a folder of reference files kept as one plain text file (a pack), and back. Python 3.8+.

A pack starts with comment lines ('# ...'). Then, for each file, a line '=== <path> <size> <sha256> [<mode>]' and exactly
<size> bytes of the file, followed by one newline. Reading a pack checks every size and sha256, so a pack that was edited
by hand, or cut short, is refused instead of giving different files.

  refpack.py unpack <pack> <dir>              writes the files into <dir> (created when missing)
  refpack.py pack [--modes] <dir> <pack> [<comment>]
                                              the files of <dir> and its subfolders (sorted by path) into <pack>

unpack creates each file as cp would from a file with the pack's own mode (the umask applies), so the files are the same
as those of a folder copied with cp, byte for byte; a file packed with --modes gets its own mode back instead.
"""
import hashlib
import os
import sys

HEAD = b"=== "


def read(path, modes=None):
    """{name: bytes} of the pack at path, in the pack's order; modes (a dict), when given, gets each recorded mode."""
    with open(path, "rb") as f:
        data = f.read()
    out, p = {}, 0
    while p < len(data) and data.startswith(b"#", p):
        p = data.index(b"\n", p) + 1
    while p < len(data):
        if not data.startswith(HEAD, p):
            raise ValueError("%s: no file header at byte %d" % (path, p))
        e = data.index(b"\n", p)
        parts = data[p + len(HEAD):e].decode().split(" ")
        if len(parts) not in (3, 4) or not parts[1].isdigit() or parts[0].startswith("/") \
                or any(x in ("", ".", "..") for x in parts[0].split("/")) \
                or (len(parts) == 4 and not (len(parts[3]) == 4 and set(parts[3]) <= set("01234567"))):
            raise ValueError("%s: a bad file header at byte %d" % (path, p))
        if len(parts) == 4 and modes is not None:
            modes[parts[0]] = int(parts[3], 8)
        name, size, digest = parts[0], int(parts[1]), parts[2]
        body = data[e + 1:e + 1 + size]
        if len(body) != size or data[e + 1 + size:e + 2 + size] != b"\n":
            raise ValueError("%s: %s is cut short" % (path, name))
        if hashlib.sha256(body).hexdigest() != digest:
            raise ValueError("%s: %s does not match its sha256" % (path, name))
        if name in out:
            raise ValueError("%s: %s is in the pack twice" % (path, name))
        out[name] = body
        p = e + 2 + size
    return out


def unpack(path, dest):
    modes = {}
    files = read(path, modes)
    mode = os.stat(path).st_mode & 0o777
    os.makedirs(dest, exist_ok=True)
    for name, body in files.items():
        if "/" in name:
            os.makedirs(os.path.join(dest, os.path.dirname(name)), exist_ok=True)
        fd = os.open(os.path.join(dest, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        if name in modes:
            os.chmod(os.path.join(dest, name), modes[name])
    return sorted(files)


def pack(src, path, comment="", modes=False):
    out = [b"# " + line.encode() + b"\n" for line in comment.splitlines()]
    names = []
    for top, dirs, files in os.walk(src):
        names += [os.path.relpath(os.path.join(top, f), src).replace(os.sep, "/") for f in files]
    for name in sorted(names):
        p = os.path.join(src, name)
        if os.path.islink(p) or not os.path.isfile(p):
            raise ValueError("%s: not a plain file" % p)
        with open(p, "rb") as f:
            body = f.read()
        mode = b" %04o" % (os.stat(p).st_mode & 0o777) if modes else b""
        out.append(b"%s%s %d %s%s\n" % (HEAD, name.encode(), len(body), hashlib.sha256(body).hexdigest().encode(), mode))
        out.append(body + b"\n")
    with open(path, "wb") as f:
        f.write(b"".join(out))


def main(argv):
    if len(argv) == 3 and argv[0] == "unpack":
        unpack(argv[1], argv[2])
    elif argv[:2] == ["pack", "--modes"] and len(argv) in (4, 5):
        pack(argv[2], argv[3], argv[4] if len(argv) == 5 else "", modes=True)
    elif len(argv) in (3, 4) and argv[0] == "pack":
        pack(argv[1], argv[2], argv[3] if len(argv) == 4 else "")
    else:
        sys.exit(__doc__.split("\n\n")[2])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
