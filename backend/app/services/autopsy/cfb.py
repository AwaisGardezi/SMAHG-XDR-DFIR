"""Minimal Compound File Binary (OLE2) reader.

Legacy Office documents, ``vbaProject.bin`` and MSI databases are all compound
files: a FAT-backed container of named streams. The platform has no ``olefile``
dependency, and shelling out to one is not an option in a read-only analysis
path, so this module implements the small subset needed to *list streams and
read a bounded slice of one*.

It is intentionally not a writer and not a general filesystem: red-black tree
ordering is ignored, directory entries are read linearly, and every chain walk
is cycle-checked and bounded. A malformed file produces warnings, not a loop.
"""
from __future__ import annotations

import struct

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
MAX_SECTORS = 200_000


class CompoundFileError(ValueError):
    """The bytes are not a readable compound file."""


class CompoundFile:
    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or data[:8] != MAGIC:
            raise CompoundFileError("not an OLE compound file")
        self.data = data
        self.warnings: list[str] = []
        sector_shift = struct.unpack_from("<H", data, 30)[0]
        mini_shift = struct.unpack_from("<H", data, 32)[0]
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise CompoundFileError(f"unsupported sector shift {sector_shift}/{mini_shift}")
        self.sector_size = 1 << sector_shift
        self.mini_size = 1 << mini_shift
        self.mini_cutoff = struct.unpack_from("<I", data, 56)[0] or 4096
        self.fat_sector_count = struct.unpack_from("<I", data, 44)[0]
        self.dir_start = struct.unpack_from("<I", data, 48)[0]
        self.mini_fat_start = struct.unpack_from("<I", data, 60)[0]
        self.mini_fat_count = struct.unpack_from("<I", data, 64)[0]
        self.difat_start = struct.unpack_from("<I", data, 68)[0]
        self.difat_count = struct.unpack_from("<I", data, 72)[0]

        self.fat = self._build_fat()
        self.entries = self._read_directory()
        self.mini_fat = self._build_mini_fat()
        self.mini_stream = self._read_root_mini_stream()

    # -- sector helpers ---------------------------------------------------- #
    def _sector(self, index: int) -> bytes:
        offset = (index + 1) * self.sector_size
        if index >= MAX_SECTORS or offset + self.sector_size > len(self.data):
            raise CompoundFileError(f"sector {index} out of bounds")
        return self.data[offset : offset + self.sector_size]

    def _chain(self, start: int, table: list[int]) -> list[int]:
        seen: set[int] = set()
        chain: list[int] = []
        current = start
        while current not in (ENDOFCHAIN, FREESECT) and current < len(table):
            if current in seen:
                self.warnings.append(f"cycle in sector chain at {current}")
                break
            seen.add(current)
            chain.append(current)
            if len(chain) > MAX_SECTORS:
                self.warnings.append("sector chain exceeds the safety bound")
                break
            current = table[current]
        return chain

    def _read_chain(self, start: int, table: list[int], limit: int) -> bytes:
        out = bytearray()
        for index in self._chain(start, table):
            try:
                out.extend(self._sector(index))
            except CompoundFileError as exc:
                self.warnings.append(str(exc))
                break
            if len(out) >= limit:
                break
        return bytes(out[:limit])

    # -- structures -------------------------------------------------------- #
    def _build_fat(self) -> list[int]:
        difat: list[int] = list(struct.unpack_from("<109I", self.data, 76))
        if self.difat_start not in (ENDOFCHAIN, FREESECT):
            current = self.difat_start
            seen: set[int] = set()
            for _ in range(min(self.difat_count, 1000)):
                if current in seen or current >= MAX_SECTORS:
                    break
                seen.add(current)
                try:
                    sector = self._sector(current)
                except CompoundFileError:
                    break
                values = struct.unpack_from(f"<{self.sector_size // 4}I", sector, 0)
                difat.extend(values[:-1])
                current = values[-1]
        fat: list[int] = []
        for sector_index in difat[: min(len(difat), self.fat_sector_count + 109)]:
            if sector_index in (FREESECT, ENDOFCHAIN):
                continue
            try:
                sector = self._sector(sector_index)
            except CompoundFileError as exc:
                self.warnings.append(str(exc))
                continue
            fat.extend(struct.unpack_from(f"<{self.sector_size // 4}I", sector, 0))
        return fat

    def _read_directory(self) -> list[dict]:
        blob = self._read_chain(self.dir_start, self.fat, 64 * 1024 * 1024)
        entries: list[dict] = []
        for offset in range(0, len(blob) - 127, 128):
            raw = blob[offset : offset + 128]
            name_len = struct.unpack_from("<H", raw, 64)[0]
            if name_len < 2 or name_len > 64:
                continue
            name = raw[: name_len - 2].decode("utf-16le", "replace")
            entry_type = raw[66]
            if entry_type not in (1, 2, 5):
                continue
            start = struct.unpack_from("<I", raw, 116)[0]
            size = struct.unpack_from("<Q", raw, 120)[0]
            entries.append(
                {
                    "name": name,
                    "type": {1: "storage", 2: "stream", 5: "root"}.get(entry_type, "?"),
                    "start": start,
                    "size": size,
                    "left": struct.unpack_from("<I", raw, 68)[0],
                    "right": struct.unpack_from("<I", raw, 72)[0],
                    "child": struct.unpack_from("<I", raw, 76)[0],
                }
            )
        return entries

    def _build_mini_fat(self) -> list[int]:
        if self.mini_fat_start in (ENDOFCHAIN, FREESECT) or not self.mini_fat_count:
            return []
        blob = self._read_chain(self.mini_fat_start, self.fat, self.mini_fat_count * self.sector_size + 4096)
        return list(struct.unpack_from(f"<{len(blob) // 4}I", blob, 0))

    def _read_root_mini_stream(self) -> bytes:
        root = next((e for e in self.entries if e["type"] == "root"), None)
        if root is None:
            return b""
        return self._read_chain(root["start"], self.fat, min(root["size"], 64 * 1024 * 1024))

    # -- public ------------------------------------------------------------ #
    def streams(self) -> list[dict]:
        return [
            {"name": e["name"], "size": e["size"], "type": e["type"]}
            for e in self.entries
            if e["type"] == "stream"
        ]

    def read(self, name: str, limit: int = 8 * 1024 * 1024) -> bytes:
        entry = next(
            (e for e in self.entries if e["type"] == "stream" and e["name"].lower() == name.lower()),
            None,
        )
        if entry is None:
            return b""
        size = min(entry["size"], limit)
        if entry["size"] < self.mini_cutoff and self.mini_fat:
            out = bytearray()
            for index in self._chain(entry["start"], self.mini_fat):
                offset = index * self.mini_size
                if offset + self.mini_size > len(self.mini_stream):
                    break
                out.extend(self.mini_stream[offset : offset + self.mini_size])
                if len(out) >= size:
                    break
            return bytes(out[:size])
        return self._read_chain(entry["start"], self.fat, size)
