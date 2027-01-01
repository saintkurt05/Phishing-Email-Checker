"""Writes tiny Outlook .msg files, so that no real one has to be stored here.

A .msg file is a small file system (Compound File Binary) with one stream per email property.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Sequence, Tuple, Union

Tree = Dict[str, Union[bytes, "Tree"]]  # type: ignore[misc]

END, FREE, NONE, FAT_SECTOR = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFD
SECTOR, MINI = 512, 64


def _pad(data: bytes, size: int) -> bytes:
    return data + b"\x00" * (-len(data) % size)


def compound_file(tree: Tree) -> bytes:
    entries: List[List[object]] = [["Root Entry", 5, NONE, NONE, 0, 0]]
    mini_stream = b""
    mini_fat: List[int] = []

    def add(children: Tree) -> int:
        """Store the children as a chain of right siblings and return the first one."""
        nonlocal mini_stream
        first, previous = NONE, None
        for name in sorted(children, key=lambda n: (len(n), n.upper())):
            content = children[name]
            index = len(entries)
            entry: List[object] = [name, 1, NONE, NONE, END, 0]  # name, type, right, child, start
            entries.append(entry)
            if previous is None:
                first = index
            else:
                previous[2] = index
            previous = entry
            if isinstance(content, dict):
                entry[1], entry[4] = 1, 0
                entry[3] = add(content)
            else:
                entry[1], entry[5] = 2, len(content)
                if content:
                    start = len(mini_fat)
                    count = -(-len(content) // MINI)
                    entry[4] = start
                    mini_fat.extend(range(start + 1, start + count))
                    mini_fat.append(END)
                    mini_stream += _pad(content, MINI)
        return first

    entries[0][3] = add(tree)

    def chain(start: int, count: int) -> List[int]:
        return list(range(start + 1, start + count)) + [END] if count else []

    directory_size = -(-len(entries) * 128 // SECTOR)
    mini_fat_bytes = struct.pack(f"<{len(mini_fat)}I", *mini_fat)
    mini_fat_bytes += b"\xff" * (-len(mini_fat_bytes) % SECTOR)
    stream_bytes = _pad(mini_stream, SECTOR)
    sizes = [directory_size, len(mini_fat_bytes) // SECTOR, len(stream_bytes) // SECTOR]
    assert sum(sizes) < 127, "one allocation sector is enough for tests"
    directory_at, mini_fat_at = 1, 1 + sizes[0]
    stream_at = mini_fat_at + sizes[1]
    fat = [FAT_SECTOR, *chain(directory_at, sizes[0]), *chain(mini_fat_at, sizes[1])]
    fat += chain(stream_at, sizes[2])
    fat += [FREE] * (128 - len(fat))
    entries[0][4], entries[0][5] = (stream_at if sizes[2] else END), len(mini_stream)

    directory = b""
    for name, kind, right, child, start, size in entries:
        raw = str(name).encode("utf-16-le")
        directory += raw.ljust(64, b"\x00") + struct.pack(
            "<HBBIII16sIQQIQ", len(raw) + 2, kind, 1, NONE, right, child, b"", 0, 0, 0, start, size
        )
    header = struct.pack(
        "<8s16sHHHHH6sIIIIIIIIII",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"", 0x3E, 3, 0xFFFE, 9, 6, b"", 0, 1,
        directory_at, 0, 4096, mini_fat_at if sizes[1] else END, sizes[1], END, 0, 0,
    )  # fmt: skip
    header += b"\xff" * (SECTOR - len(header))
    return (
        header
        + struct.pack("<128I", *fat)
        + _pad(directory, SECTOR)
        + mini_fat_bytes
        + stream_bytes
    )


def _text(number: str, value: str) -> Tuple[str, bytes]:
    return f"__substg1.0_{number}001F", value.encode("utf-16-le")


def make_msg(
    *,
    headers: str,
    subject: str,
    body: str,
    attachments: Sequence[Tuple[str, bytes]] = (),
) -> bytes:
    tree: Tree = {
        "__properties_version1.0": struct.pack("<8xIIII8x", 0, len(attachments), 0, 0),
        "__nameid_version1.0": {
            "__substg1.0_00020102": b"",
            "__substg1.0_00030102": b"",
            "__substg1.0_00040102": b"",
        },
        **dict(
            [
                _text("001A", "IPM.Note"),
                _text("0037", subject),
                _text("007D", headers),
                _text("1000", body),
            ]
        ),
    }
    for index, (name, content) in enumerate(attachments):
        by_value = struct.pack("<HHIQ", 0x0003, 0x3705, 6, 1)
        tree[f"__attach_version1.0_#{index:08X}"] = {
            "__properties_version1.0": b"\x00" * 8 + by_value,
            "__substg1.0_37010102": content,
            **dict([_text("3704", name), _text("3707", name)]),
        }
    return compound_file(tree)
