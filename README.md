# SSH Key Installer (LEDMatrix plugin)

A one-off helper for getting back into a Pi you can't log in to.

Paste your computer's SSH **public** key into this plugin's settings and
save. The plugin adds it to `~/.ssh/authorized_keys` for the user LEDMatrix is
installed under, so `ssh <user>@<pi>` logs in with the key, no password needed.

It works because the LEDMatrix display service runs as root. The plugin only
ever adds the one key you paste: it never removes keys or changes passwords.
Its screen in the rotation shows what happened ("SSH key added for colinward").
**Uninstall it once you're in.**

Nothing private lives in this repository. Your public key goes in the
plugin's settings on the Pi, not here.

## Settings

| Setting | Default | |
|---|---|---|
| `public_key` | empty | One line starting `ssh-ed25519` or `ssh-rsa`. Private keys are rejected. |
| `target_user` | empty | Pi user to add the key for. Blank = owner of the LEDMatrix folder. |
| `display_duration` | 10 | Seconds the status screen shows. |

## Status messages

- **Paste your SSH key in settings**: no key yet.
- **SSH key added for <user>** / **SSH key is set for <user>**: done.
- **Key rejected: ...**: not a valid single-line public key (cut off, private
  key, two lines...).
- **Couldn't find the Pi user** / **Permission denied**: check the LEDMatrix logs.
