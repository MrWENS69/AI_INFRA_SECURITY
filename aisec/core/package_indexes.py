"""What the readers of package repositories share: the clients a higher version of a stranger wins with, and the public indexes."""
from __future__ import annotations

# the clients that take the highest version, whichever member of a merged list holds it
HIGHEST_WINS = {"npm": "npm", "pypi": "pip"}
# where anybody can publish a package under a free name (pythonhosted.org is where the files of pypi.org are)
OPEN_INDEXES = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "pypi.org", "pypi.python.org",
                "files.pythonhosted.org"}


def listed(names: list[str], most: int = 8) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")
