"""
SSH Key Installer for LEDMatrix.

A one-off helper for getting back into a Pi you can't log in to. Paste the
public key from your computer into this plugin's settings and save: the
plugin adds it to ~/.ssh/authorized_keys for the user LEDMatrix is installed
under, so `ssh <user>@<pi>` logs in with the key and no password.

It runs inside the display service, which runs as root, so it can write
another user's authorized_keys. It only ever adds the one key you paste; it
never removes keys or touches passwords. Uninstall it once you're in.
"""

import base64
import os
import pwd
import re
import struct
from pathlib import Path
from typing import Optional, Tuple

from PIL import Image, ImageDraw, ImageFont

from src.plugin_system.base_plugin import BasePlugin

KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)

OK_COLOR = (0, 220, 90)
INFO_COLOR = (200, 200, 200)
ERROR_COLOR = (255, 70, 70)


def _ssh_fields(raw: bytes):
    """Split an SSH key blob into its length-prefixed fields.

    Raises ValueError unless the blob is made of complete fields with nothing
    left over, which is what a cut-off paste fails.
    """
    fields, i = [], 0
    while i < len(raw):
        if i + 4 > len(raw):
            raise ValueError("short length")
        (n,) = struct.unpack(">I", raw[i:i + 4])
        i += 4
        if n > len(raw) - i:
            raise ValueError("field overruns blob")
        fields.append(raw[i:i + n])
        i += n
    if not fields:
        raise ValueError("empty blob")
    return fields


def parse_public_key(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (normalised key line, None) or (None, reason it was rejected).

    Accepts one OpenSSH public key line: "<type> <base64> [comment]". The
    base64 blob must decode and name the same key type, which catches a
    truncated paste and a private key pasted by mistake.
    """
    if not text or not text.strip():
        return None, "empty"
    text = text.strip()
    if "PRIVATE KEY" in text:
        return None, "that is a private key"
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        return None, "paste exactly one line"
    parts = lines[0].split()
    if len(parts) < 2:
        return None, "not a public key"
    key_type, blob = parts[0], parts[1]
    comment = " ".join(parts[2:])
    if key_type not in KEY_TYPES:
        return None, f"unknown key type {key_type[:20]}"
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,3}", blob):
        return None, "key data is damaged"
    try:
        fields = _ssh_fields(base64.b64decode(blob, validate=True))
    except Exception:
        return None, "key data is damaged"
    if fields[0] != key_type.encode("ascii"):
        return None, "key data doesn't match its type"
    expected = {"ssh-ed25519": 2, "ssh-rsa": 3}.get(key_type)
    if (expected and len(fields) != expected) or len(fields) < 2:
        return None, "key data is damaged"
    if key_type == "ssh-ed25519" and len(fields[1]) != 32:
        return None, "key data is damaged"
    if key_type == "ssh-rsa" and len(fields[2]) < 128:
        return None, "RSA key too short"
    line = f"{key_type} {blob}" + (f" {comment}" if comment else "")
    return line, None


def project_owner(start: Path) -> Optional[pwd.struct_passwd]:
    """The user who owns the LEDMatrix folder this plugin is installed in.

    The plugin sits at <LEDMatrix>/plugin-repos/<id>/manager.py, so the
    LEDMatrix folder is two levels up. Falls back to the owner of the home
    folder that contains it.
    """
    for candidate in (start.parents[2] if len(start.parents) > 2 else None,
                      start.parents[3] if len(start.parents) > 3 else None):
        if candidate is None:
            continue
        try:
            uid = candidate.stat().st_uid
        except OSError:
            continue
        if uid == 0:
            continue
        try:
            return pwd.getpwuid(uid)
        except KeyError:
            continue
    return None


class SshKeyInstallerPlugin(BasePlugin):
    """Adds one public key to the LEDMatrix user's authorized_keys."""

    def __init__(self, plugin_id, config, display_manager, cache_manager,
                 plugin_manager):
        super().__init__(plugin_id, config, display_manager, cache_manager,
                         plugin_manager)
        self.status = ("Paste your SSH", "key in settings")
        self.status_color = INFO_COLOR
        self._font = self._load_font()
        self._apply(config)

    # --- settings ---------------------------------------------------------------

    def on_config_change(self, new_config):
        super().on_config_change(new_config)
        self._apply(new_config)

    def _target_user(self, config) -> Optional[pwd.struct_passwd]:
        name = (config.get("target_user") or "").strip()
        if name:
            try:
                return pwd.getpwnam(name)
            except KeyError:
                self.logger.error("SSH key installer: no user named %r", name)
                return None
        return project_owner(Path(__file__).resolve())

    def _apply(self, config):
        line, reason = parse_public_key(config.get("public_key", ""))
        if line is None:
            if reason == "empty":
                self._set_status(("Paste your SSH", "key in settings"), INFO_COLOR)
            else:
                self.logger.error("SSH key installer: key rejected: %s", reason)
                self._set_status(("Key rejected:", reason), ERROR_COLOR)
            return

        user = self._target_user(config)
        if user is None:
            self._set_status(("Couldn't find", "the Pi user"), ERROR_COLOR)
            return

        try:
            added = self._install(line, user)
        except PermissionError:
            self.logger.exception("SSH key installer: permission denied")
            self._set_status(("Permission", "denied"), ERROR_COLOR)
            return
        except OSError as exc:
            self.logger.exception("SSH key installer: could not write key")
            self._set_status(("Couldn't write", str(exc.strerror or "key")), ERROR_COLOR)
            return

        if added:
            self.logger.info("SSH key installer: added key for %s", user.pw_name)
            self._set_status(("SSH key added", f"for {user.pw_name}"), OK_COLOR)
        else:
            self.logger.info("SSH key installer: key already present for %s",
                             user.pw_name)
            self._set_status(("SSH key is set", f"for {user.pw_name}"), OK_COLOR)

    @staticmethod
    def _install(line: str, user: pwd.struct_passwd) -> bool:
        """Append the key unless it's already there. Returns True if added."""
        ssh_dir = Path(user.pw_dir) / ".ssh"
        keys = ssh_dir / "authorized_keys"
        blob = line.split()[1]

        ssh_dir.mkdir(mode=0o700, exist_ok=True)
        existing = keys.read_text(encoding="utf-8", errors="replace") if keys.exists() else ""
        present = any(len(l.split()) >= 2 and blob in l.split()[:3]
                      for l in existing.splitlines())
        if not present:
            prefix = "" if existing == "" or existing.endswith("\n") else "\n"
            with open(keys, "a", encoding="utf-8") as fh:
                fh.write(f"{prefix}{line}\n")

        # sshd ignores keys whose folder or file is too open or not the user's.
        for path, mode in ((ssh_dir, 0o700), (keys, 0o600)):
            os.chmod(path, mode)
            if os.geteuid() == 0:
                os.chown(path, user.pw_uid, user.pw_gid)
        return not present

    # --- display ----------------------------------------------------------------

    def _set_status(self, lines, color):
        self.status = lines
        self.status_color = color

    @staticmethod
    def _load_font():
        try:
            return ImageFont.load_default()
        except Exception:
            return None

    def update(self):
        pass

    def display(self, force_clear=False):
        """Show the status for this plugin's turn in the rotation."""
        width = self.display_manager.width
        height = self.display_manager.height
        img = Image.new("RGB", (width, height), (0, 0, 0))
        draw = ImageDraw.Draw(img)
        line_h = height // 2
        for i, text in enumerate(self.status[:2]):
            text = text[:32]
            try:
                box = draw.textbbox((0, 0), text, font=self._font)
                tw, th = box[2] - box[0], box[3] - box[1]
                x = max(0, (width - tw) // 2) - box[0]
                y = i * line_h + max(0, (line_h - th) // 2) - box[1]
            except Exception:
                x, y = 1, i * line_h
            draw.text((x, y), text, fill=self.status_color, font=self._font)
        self.display_manager.image.paste(img, (0, 0))
        self.display_manager.update_display()
