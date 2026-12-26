"""Text that comes from the target, made safe to show."""
from __future__ import annotations

import re

MAX_TEXT = 512
# Characters that show nothing although their category says otherwise
INVISIBLE = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0000-\U000e0fff]")


def clean(text: str, limit: int = MAX_TEXT) -> str:
    """Escape control, bidirectional and invisible characters, and cap the length."""
    out = "".join(c if c.isprintable() and not INVISIBLE.match(c) else c.encode("unicode_escape").decode()
                  for c in text[:limit + 1])
    return out if len(out) <= limit else out[:limit] + "..."
