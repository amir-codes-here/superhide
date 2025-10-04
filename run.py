#!/usr/bin/env python3
"""
superhide.py — cross-platform best-effort "super hide" tool.

Usage:
  python superhide.py hide  /path/to/target
  python superhide.py unhide /record-id-or-path
  python superhide.py list

On first run you'll be prompted for a password (used to encrypt hidden paths in DB).
"""

import argparse
import base64
import os
import sqlite3
import sys
import time
import getpass
import secrets
from datetime import datetime

# cryptography imports
try:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.fernet import Fernet, InvalidToken
except Exception as e:
    print("Missing dependency 'cryptography'. Install with: pip install cryptography")
    raise

DB_PATH = os.path.expanduser("~/.superhide.db")


# --- Encryption utilities ---------------------------------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte key for Fernet from password+salt."""
    password_bytes = password.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password_bytes))
    return key


def encrypt_text(fernet: Fernet, plaintext: str) -> bytes:
    return fernet.encrypt(plaintext.encode("utf-8"))


def decrypt_text(fernet: Fernet, token: bytes) -> str:
    return fernet.decrypt(token).decode("utf-8")


# --- DB setup ---------------------------------------------------------------
def init_db_if_needed(conn: sqlite3.Connection):
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS meta (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        salt BLOB NOT NULL,
        created_at REAL NOT NULL
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS hidden_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        platform TEXT NOT NULL,
        enc_path BLOB NOT NULL,
        enc_original_path BLOB,
        hidden_path TEXT,
        method TEXT NOT NULL,
        extra TEXT,
        timestamp REAL NOT NULL
    );
    """)
    conn.commit()


def get_or_create_salt(conn: sqlite3.Connection):
    cur = conn.cursor()
    cur.execute("SELECT salt FROM meta WHERE id = 1")
    row = cur.fetchone()
    if row:
        return row[0]
    salt = secrets.token_bytes(16)
    cur.execute("INSERT INTO meta (id, salt, created_at) VALUES (1, ?, ?)", (salt, time.time()))
    conn.commit()
    return salt


# --- Platform-specific hide/unhide methods ---------------------------------
import subprocess

def windows_hide(path: str):
    # use attrib +h +s
    subprocess.check_call(["attrib", "+h", "+s", path], shell=False)


def windows_unhide(path: str):
    subprocess.check_call(["attrib", "-h", "-s", path], shell=False)


def macos_hide(path: str):
    # chflags hidden
    subprocess.check_call(["chflags", "hidden", path], shell=False)


def macos_unhide(path: str):
    subprocess.check_call(["chflags", "nohidden", path], shell=False)


def linux_hide_dot_rename(path: str):
    # rename to dotfile in same directory, store new name
    d = os.path.dirname(path) or "."
    base = os.path.basename(path)
    hidden_name = "." + base
    hidden_path = os.path.join(d, hidden_name)

    # avoid clobbering existing item: append random suffix if needed
    if os.path.exists(hidden_path):
        hidden_path = os.path.join(d, "." + base + "." + secrets.token_hex(6))

    os.rename(path, hidden_path)
    return hidden_path


def linux_unhide_rename(hidden_path: str, original_path: str):
    # move back (original_path may already exist — fail if so)
    if os.path.exists(original_path):
        raise FileExistsError(f"Cannot restore: target already exists: {original_path}")
    os.rename(hidden_path, original_path)


def linux_hide_naughty_dotfile_list(path: str):
    # For many Linux desktop file managers (GNOME/Nautilus), you can add the filename
    # to a ".hidden" file in the directory to hide it from the GUI even if "show hidden" is on.
    # This is a best-effort addition (not universal).
    parent = os.path.dirname(path) or "."
    name = os.path.basename(path)
    hidden_file = os.path.join(parent, ".hidden")
    try:
        with open(hidden_file, "a+", encoding="utf-8") as f:
            f.seek(0)
            entries = {line.strip() for line in f if line.strip()}
            if name not in entries:
                f.write(name + "\n")
    except Exception:
        pass
    return hidden_file


def linux_unhide_remove_from_dotfile(path: str):
    parent = os.path.dirname(path) or "."
    name = os.path.basename(path)
    hidden_file = os.path.join(parent, ".hidden")
    if not os.path.exists(hidden_file):
        return False
    try:
        with open(hidden_file, "r", encoding="utf-8") as f:
            lines = [line.rstrip("\n") for line in f]
        new_lines = [ln for ln in lines if ln.strip() != name]
        with open(hidden_file, "w", encoding="utf-8") as f:
            f.write("\n".join(new_lines) + ("\n" if new_lines else ""))
        return True
    except Exception:
        return False


# --- High level operations -------------------------------------------------
def connect_db():
    conn = sqlite3.connect(DB_PATH)
    init_db_if_needed(conn)
    return conn


def setup_fernet_from_password(conn: sqlite3.Connection, password: str):
    salt = get_or_create_salt(conn)
    key = derive_key(password, salt)
    f = Fernet(key)
    return f, salt


def record_hidden(conn: sqlite3.Connection, platform_str: str, fernet: Fernet, real_path: str,
                  stored_path_encrypted: bytes, method: str, hidden_path: str = None, extra: str = None):
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO hidden_files (platform, enc_path, enc_original_path, hidden_path, method, extra, timestamp)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (platform_str, stored_path_encrypted, encrypt_text(fernet, real_path), hidden_path, method, extra, time.time()))
    conn.commit()
    return cur.lastrowid


def find_record_by_id_or_path(conn: sqlite3.Connection, fernet: Fernet, identifier: str):
    cur = conn.cursor()
    # If numeric, try by id
    if identifier.isdigit():
        cur.execute("SELECT id, platform, enc_path, enc_original_path, hidden_path, method, extra, timestamp FROM hidden_files WHERE id = ?",
                    (int(identifier),))
        row = cur.fetchone()
        if row:
            return row
    # Otherwise try to match decrypted path equals identifier
    cur.execute("SELECT id, platform, enc_path, enc_original_path, hidden_path, method, extra, timestamp FROM hidden_files")
    for row in cur.fetchall():
        try:
            dec = decrypt_text(fernet, row[2])
            if dec == identifier:
                return row
        except InvalidToken:
            continue
    return None


# --- Commands ---------------------------------------------------------------
def cmd_hide(args, password):
    path = os.path.abspath(args.target)
    if not os.path.exists(path):
        print("Target does not exist:", path)
        return

    conn = connect_db()
    fernet, salt = setup_fernet_from_password(conn, password)

    platform_str = sys.platform
    method_used = None
    hidden_path = None
    extra = None

    try:
        if platform_str.startswith("win"):
            windows_hide(path)
            method_used = "windows_attrib_h_s"
        elif platform_str == "darwin":
            # use chflags hidden
            macos_hide(path)
            method_used = "macos_chflags_hidden"
        else:
            # Linux / other UNIX: attempt multiple tricks
            # 1) Try to rename to dotfile (works well for many explorers)
            try:
                hidden_path = linux_hide_dot_rename(path)
                method_used = "linux_dot_rename"
                extra = "renamed"
            except Exception:
                # fallback: add to .hidden in parent directory
                try:
                    hf = linux_hide_naughty_dotfile_list(path)
                    method_used = "linux_dotfile_list"
                    extra = hf
                except Exception:
                    raise RuntimeError("Failed to hide on this Linux system")
        # Record encrypted path (we store encrypted real path to be able to restore)
        enc_path = encrypt_text(fernet, path)
        rec_id = record_hidden(conn, platform_str, fernet, path, enc_path, method_used, hidden_path, extra)
        print(f"Hid {path!r} using method {method_used}. Record id: {rec_id}")
    except Exception as e:
        print("Error while hiding:", e)
    finally:
        conn.close()


def cmd_list(args, password):
    conn = connect_db()
    fernet, salt = setup_fernet_from_password(conn, password)
    cur = conn.cursor()
    cur.execute("SELECT id, platform, enc_path, enc_original_path, hidden_path, method, extra, timestamp FROM hidden_files ORDER BY timestamp DESC")
    rows = cur.fetchall()
    if not rows:
        print("No recorded hidden files.")
        conn.close()
        return
    print("Recorded hidden files:")
    for r in rows:
        id_, platform, enc_path, enc_orig, hidden_path, method, extra, ts = r
        try:
            dec = decrypt_text(fernet, enc_path)
        except InvalidToken:
            dec = "<decrypt failed: wrong password?>"
        try:
            orig = decrypt_text(fernet, enc_orig)
        except Exception:
            orig = None
        tstr = datetime.fromtimestamp(ts).isoformat()
        print(f"ID {id_} | platform={platform} | method={method} | time={tstr}")
        print(f"    stored_path: {dec}")
        if orig:
            print(f"    original_path (redundant): {orig}")
        if hidden_path:
            print(f"    hidden_path: {hidden_path}")
        if extra:
            print(f"    extra: {extra}")
    conn.close()


def cmd_unhide(args, password):
    identifier = args.target
    conn = connect_db()
    fernet, salt = setup_fernet_from_password(conn, password)
    row = find_record_by_id_or_path(conn, fernet, identifier)
    if not row:
        print("No record found for identifier:", identifier)
        conn.close()
        return
    id_, platform, enc_path, enc_orig, hidden_path, method, extra, ts = row
    try:
        target_path = decrypt_text(fernet, enc_path)
    except InvalidToken:
        print("Failed to decrypt stored path — is the password correct?")
        conn.close()
        return

    try:
        if method == "windows_attrib_h_s":
            if not os.path.exists(target_path):
                print("Warning: target not present on disk:", target_path)
            else:
                windows_unhide(target_path)
            print("Unhid (Windows attributes) ->", target_path)
        elif method == "macos_chflags_hidden":
            if not os.path.exists(target_path):
                print("Warning: target not present:", target_path)
            else:
                macos_unhide(target_path)
            print("Unhid (macOS chflags) ->", target_path)
        elif method == "linux_dot_rename":
            # hidden_path holds where we renamed it to; fallback: try to reconstruct dot name
            if hidden_path and os.path.exists(hidden_path):
                linux_unhide_rename(hidden_path, target_path)
                print(f"Restored {hidden_path} -> {target_path}")
            else:
                # maybe user moved it manually; try to compute dot name
                parent = os.path.dirname(target_path) or "."
                candidate = os.path.join(parent, "." + os.path.basename(target_path))
                if os.path.exists(candidate):
                    linux_unhide_rename(candidate, target_path)
                    print(f"Restored {candidate} -> {target_path}")
                else:
                    print("Hidden path not found on disk; cannot restore automatically.")
        elif method == "linux_dotfile_list":
            ok = linux_unhide_remove_from_dotfile(target_path)
            if ok:
                print("Removed entry from .hidden in parent directory for", target_path)
            else:
                print("Could not find or edit .hidden; manual cleanup may be needed.")
        else:
            print("Unknown/unhandled method:", method)
    except Exception as e:
        print("Error during unhide:", e)
        conn.close()
        return

    # remove record from DB after successful unhide (safer than leaving it)
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM hidden_files WHERE id = ?", (id_,))
        conn.commit()
        print(f"Record {id_} removed from DB.")
    except Exception as e:
        print("Warning: failed to remove record from DB:", e)
    finally:
        conn.close()


# --- CLI ---------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="SuperHide — best-effort reversible hiding tool (Windows/macOS/Linux)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    h1 = sub.add_parser("hide", help="Super-hide a file or directory")
    h1.add_argument("target", help="Path to file or directory to hide")

    u1 = sub.add_parser("unhide", help="Unhide a previously hidden file (by record id or original path)")
    u1.add_argument("target", help="Record id (number) or the original path that was hidden")

    l1 = sub.add_parser("list", help="List all recorded hidden files")

    args = parser.parse_args()

    # Prompt for password (required to encrypt/decrypt DB entries)
    password = getpass.getpass("Enter password for DB encryption: ")
    if not password:
        print("Password required.")
        return

    if args.cmd == "hide":
        cmd_hide(args, password)
    elif args.cmd == "list":
        cmd_list(args, password)
    elif args.cmd == "unhide":
        cmd_unhide(args, password)


if __name__ == "__main__":
    main()
