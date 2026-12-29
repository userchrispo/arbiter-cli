"""Add the Studio connector to one user-selected AI app configuration."""
import json
import math
import os
from pathlib import Path
import stat
import tempfile

APPS = {"claude_desktop_config.json": "Claude Desktop", "mcp_config.json": "Antigravity"}
LIMIT = 1024 * 1024
NAME = "arbiter-studio"


class Refused(Exception):
    """Only include fixed text suitable for the setup dialog."""


def _unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return values


def _number(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("Invalid JSON number")
    return parsed


def _insert(raw, entry):
    text = raw.decode("utf-8")
    if not text.strip(" \r\n\t"):
        text = "{}"
    decoder = json.JSONDecoder(object_pairs_hook=_unique, parse_float=_number, parse_constant=_number)
    data = decoder.decode(text)
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers", {}), dict):
        raise ValueError("Invalid settings")
    servers = data.get("mcpServers", {})
    if any(k.casefold() == "mcpservers" and k != "mcpServers" for k in data):
        raise ValueError("Ambiguous settings")
    for key in servers:
        if key.casefold() == NAME:
            if key == NAME and servers[key] == entry:
                return None
            raise Refused("This file already has a different Arbiter setup. Check it in your AI app.")

    # Insert into the original bytes so unrelated numbers, escape sequences and spacing survive.
    start = text.index("{") + 1
    if "mcpServers" in data:
        pos = start
        while True:
            key, pos = decoder.raw_decode(text, text.index('"', pos))
            pos = text.index(":", pos) + 1
            if key == "mcpServers":
                start = text.index("{", pos) + 1
                break
            while text[pos].isspace():
                pos += 1
            _, pos = decoder.raw_decode(text, pos)
        addition = {NAME: entry}
        comma = bool(servers)
    else:
        addition = {"mcpServers": {NAME: entry}}
        comma = bool(data)
    fragment = json.dumps(addition)[1:-1] + ("," if comma else "")
    result = (text[:start] + fragment + text[start:]).encode("utf-8")
    if len(result) > LIMIT:
        raise Refused("The updated settings file would exceed 1 MB. Use Copy MCP setup.")
    return result


def _snapshot(path):
    if (path.name not in APPS or not path.is_absolute() or ".." in path.parts
            or not str(path).isprintable() or path.drive.startswith("\\") or path.anchor == "//"):
        raise Refused("Choose claude_desktop_config.json or mcp_config.json in your AI app's folder.")
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise Refused("Choose the original file in a local folder without links.")
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_mode & stat.S_IWUSR
            or (os.name == "posix" and info.st_uid != os.getuid())):
        raise Refused("Choose a writable settings file you own. Linked files are unsupported.")
    with open(path, "rb", opener=_open_local) as file:
        current = os.fstat(file.fileno())
        if not os.path.samestat(info, current):
            raise Refused("The file changed. Close your AI app and try again.")
        raw = file.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise Refused("This file exceeds 1 MB. Use Copy MCP setup.")
    return raw, info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns


def _open_local(path, flags):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))


def _private_copy(path, suffix, raw):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".arbiter-", suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
    except OSError:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


def _apply(path, snapshot, updated):
    def unchanged():
        if _snapshot(path) != snapshot:
            raise Refused("Your settings changed. Close your AI app and try again.")

    unchanged()
    staged = _private_copy(path, ".tmp", updated)
    try:
        backup = _private_copy(path, ".bak", snapshot[0])
        unchanged()
        os.replace(staged, path)
        return backup
    finally:
        staged.unlink(missing_ok=True)


def setup(root, config):
    """Preview and confirm one addition. Nothing runs until the AI app restarts."""
    from tkinter import filedialog, messagebox

    selected = filedialog.askopenfilename(
        parent=root, title="Choose claude_desktop_config.json or mcp_config.json",
        filetypes=[("JSON files", "*.json")])
    if not selected:
        return
    path = Path(selected)
    entry = config["mcpServers"][NAME]
    try:
        snapshot = _snapshot(path)
        updated = _insert(snapshot[0], entry)
        app = APPS[path.name]
        if updated is None:
            messagebox.showinfo("Already set up", f"Restart {app} and ask it to use arbiter_pair_studio.", parent=root)
            return
        if not messagebox.askokcancel(
                f"Add Arbiter to {app}?",
                f"Quit {app} first. Check that this is your private settings file.\n\n{path}\n\n"
                f"{app} will use this Python program to start Arbiter.\n{entry['command']}\n"
                f"{entry['args'][1]}\n\n"
                "Arbiter will save a backup beside the file and add one connection. "
                "Both files may contain secrets. Continue only in a private folder.",
                parent=root, default="cancel"):
            return
        backup = _apply(path, snapshot, updated)
    except Refused as exc:
        messagebox.showerror("Setup stopped", str(exc), parent=root)
    except (ValueError, RecursionError):
        messagebox.showerror("Setup stopped", "The settings file has an invalid format or repeated names. Check it in your AI app.", parent=root)
    except OSError:
        messagebox.showerror("Setup stopped", "Check file permissions and disk space. You can also use Copy MCP setup.", parent=root)
    else:
        messagebox.showinfo("Arbiter added",
                            f"Restart {app}. Ask it to use arbiter_pair_studio and show your private code. "
                            f"Paste the code into Ask AI in Studio.\n\nBackup in the same folder\n{backup.name}", parent=root)
