"""Where a link in a document leads, as far as the checks need to know."""

from __future__ import annotations

import re
from urllib.parse import unquote

__all__ = ["is_absolute", "is_network_share"]

_SLASHES = re.compile(r"(/*)([^/]*)")
_DRIVE = re.compile(r"[a-z][:|]")
_SCHEME = re.compile(r"[a-z][a-z0-9+.\-]*:")
_INVISIBLE = re.compile(r"[\x00-\x20]+")


def _normalize(target: str) -> str:
    return _INVISIBLE.sub("", unquote(target)).replace("\\", "/").lower()


def is_network_share(target: str) -> bool:
    """Whether opening ``target`` makes Windows log on to a file server.

    It does so by itself for a UNC path, and thereby hands the server the user's (hashed)
    credentials.  Such a path is written ``\\\\host\\share``, ``//host/share``,
    ``file://host/share``, ``file:////host/share``, ``\\\\?\\UNC\\host`` or ``smb:``.
    ``file:///C:/x`` is a local file.
    """
    path = _normalize(target)
    if path.startswith("smb:"):
        return True
    is_url = path.startswith("file:")
    match = _SLASHES.match(path.removeprefix("file:"))
    if match is None:  # pragma: no cover - the pattern matches anything
        return False
    slashes, host = len(match.group(1)), match.group(2)
    if slashes < 2 or not host or (is_url and slashes == 3):
        return False
    if host in ("?", "."):  # a Windows device path: \\?\UNC\host\share or \\?\C:\x
        return path[match.end() :].startswith("/unc/")
    return host != "localhost" and not _DRIVE.match(host)


def is_absolute(target: str) -> bool:
    """Whether ``target`` leads out of the document by naming a scheme, a host or a path
    from the root (rather than a member of the document or a file next to it)."""
    path = _normalize(target)
    return path.startswith("/") or bool(_SCHEME.match(path))
