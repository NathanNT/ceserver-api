"""Byte patterns with wildcards ("array of bytes")."""
from __future__ import annotations

import re
from collections.abc import Iterator

_TOKEN = re.compile(r"[0-9A-Fa-f?]{2}|\?|\*")


class BytePattern:
    """A parsed pattern: ``"4B 00 ?? 04"``, ``"4B00??04"``, ``"4B 0? 04"`` or plain bytes.

    ``??``, ``?`` and ``*`` match any byte; ``4?`` and ``?B`` match half a byte.
    """

    def __init__(self, pattern: str | bytes):
        if isinstance(pattern, (bytes, bytearray)):
            self.values = bytes(pattern)
            self.masks = b"\xff" * len(pattern)
        else:
            self.values, self.masks = self._parse(pattern)
        if not self.values:
            raise ValueError("Empty pattern")
        if not any(self.masks):
            raise ValueError("A pattern needs at least one byte that is not a wildcard")
        self._regex = re.compile(b"".join(
            self._regex_for(value, mask) for value, mask in zip(self.values, self.masks)), re.DOTALL)

    @staticmethod
    def _parse(text: str) -> tuple[bytes, bytes]:
        values, masks = bytearray(), bytearray()
        for word in text.replace(",", " ").split():
            position = 0
            while position < len(word):
                token = _TOKEN.match(word, position)
                if token is None:
                    raise ValueError(f"Invalid byte pattern near {word[position:]!r}")
                position = token.end()
                digits = token.group()
                if digits in ("?", "*"):
                    digits = "??"
                values.append(int(digits.replace("?", "0"), 16))
                masks.append((0xF0 if digits[0] != "?" else 0) | (0x0F if digits[1] != "?" else 0))
        return bytes(values), bytes(masks)

    @staticmethod
    def _regex_for(value: int, mask: int) -> bytes:
        if mask == 0xFF:
            return re.escape(bytes([value]))
        if mask == 0:
            return b"."
        if mask == 0xF0:
            return b"[\\x%02x-\\x%02x]" % (value, value | 0x0F)
        return b"[" + b"".join(b"\\x%02x" % (high << 4 | value) for high in range(16)) + b"]"

    def __len__(self) -> int:
        return len(self.values)

    def __str__(self) -> str:
        return " ".join(
            ("%X" % (value >> 4) if mask & 0xF0 else "?") + ("%X" % (value & 15) if mask & 0x0F else "?")
            for value, mask in zip(self.values, self.masks))

    @property
    def has_nibbles(self) -> bool:
        return any(mask not in (0, 0xFF) for mask in self.masks)

    def find_all(self, data) -> Iterator[int]:
        """Offsets of every match, overlapping ones included."""
        search = self._regex.search
        match = search(data)
        while match:
            yield match.start()
            match = search(data, match.start() + 1)

    def server_buffers(self) -> bytes:
        """Pattern then mask, as CMD_AOBSCAN reads them (``scansize`` bytes each).

        Upstream compares byte ``k`` unless ``mask[k] == '?'``, and takes the
        pattern length from ``strlen(mask)`` although it never adds a
        terminator. One more byte is therefore sent, so that the mask ends with
        a zero of its own; that byte takes no part in the comparison.
        """
        mask = b"".join(b"x" if m == 0xFF else b"?" for m in self.masks)
        return self.values + b"\0" + mask + b"\0"
