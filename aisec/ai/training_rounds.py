"""The updates of a federated learning round, read from outside: what each participant sent, against the model it was
sent.

MITRE ATLAS AML.T0147.002, Model Update Poisoning: adversaries "submit malicious model parameters or parameter updates
to a collaborative learning process", "may control one or more participating clients", and "scaling the contribution
can increase its influence on the shared model". The server sees no data, only updates: the round has to be kept to be
read. A folder of rounds, each a folder with ``global.*`` (the model as it was sent)
and one file per participant, named as it is named from one round to the next.

What is reported, and what it rests on:

* an update far larger than the others of its round. A participant that wants its model to survive the average sends
  it multiplied (Bagdasaryan et al., arXiv 1807.00459, "model replacement");
* participants that sent one and the same direction (Fung et al., arXiv 1808.04866: sybils are told by it, since
  honest participants learn from data of their own);
* an update that cannot be averaged: a value that is not a number, another shape than the model's.

Measured with real training on three public datasets, 216 clean federations of 5, 10 and 30 participants whose data is
split evenly or very unevenly (33,888 honest updates): 26 updates are above five times the median of their round, all
in two federations of five participants with the most uneven split, and the two most alike have a cosine of 0.99896.
A replaced model is above five times the median in 98% of 54 attacks, two copies above 0.99999 in all of them.

What this does not see: a poisoned update that is not multiplied (26% of them stand out), or that its author keeps
under the size of the others (ATLAS: "incorporating evasion objectives into local training can make the submitted
update resemble expected contributions"). The direction against the others is no sign: honest updates reach a cosine of -0.98.

Read: ``.npz`` (Flower's and NumPy's) and ``.safetensors``, a value at a time, nothing unpickled and no numerical
library needed. Nothing of an update is kept but its size.
"""
from __future__ import annotations

import ast
import math
import re
import statistics
import struct
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path

from aisec.core.targets import json_of, posix_name

SENT = "global"                 # the name of the file that holds the model as it was sent to the participants
SUFFIXES = {".npz", ".safetensors"}
FEWEST = 3                      # updates of a round needed to say what an ordinary size is
LARGE, HUGE = 5.0, 10.0         # times the median of the round
HABIT, HABIT_ROUND = 3.0, 2.0   # times what this participant sent before, when it is also this many times the median
HABIT_ROUNDS = 2                # earlier rounds needed to speak of a habit
SAME = 0.99999                  # the cosine of two updates that are copies
CHUNK = 65_536                  # values read at a time
SAMPLE = 4_096                  # values of an update compared with the others before two are read whole
MAX_BYTES = 16 * 1024 ** 3      # of one file, once decompressed
MAX_HEADER = 64 * 1024 ** 2     # of a .safetensors file, which names every array of a model in it
MAX_ARRAY_HEADER = 64 * 1024    # of a NumPy array, which describes one (NumPy itself stops at 10,000)
# what a broken or a made-up file makes the readers of the standard library say. RuntimeError: encrypted, a compression
# that is not known, nested too deep
BROKEN = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, SyntaxError, EOFError, RuntimeError,
          MemoryError, struct.error, zipfile.BadZipFile, zlib.error)
# the values that are read: struct's letter and size. Whole numbers are counters or packed weights: not compared
FLOATS = {"f2": ("e", 2), "f4": ("f", 4), "f8": ("d", 8)}
SAFE = {"F16": ("e", 2), "F32": ("f", 4), "F64": ("d", 8), "BF16": ("bf", 2)}
WHOLE = {"I8", "I16", "I32", "I64", "U8", "U16", "U32", "U64", "BOOL"}


class Unreadable(ValueError):
    """A file of a round that cannot be read as an update. The reason is the message."""


class Tensor:
    def __init__(self, shape: tuple[int, ...], kind: str, size: int, order: str, column_first: bool, start):
        self.shape, self.kind, self.size, self.order, self.column_first = shape, kind, size, order, column_first
        self.start = start              # -> a stream at the first value
        if not all(type(side) is int and side >= 0 for side in shape):
            raise Unreadable("an array without a size")
        self.count = math.prod(shape)

    def chunks(self):
        """The values, ``CHUNK`` at a time."""
        left = self.count
        with self.start() as stream:
            while left:
                n = min(left, CHUNK)
                raw = stream.read(n * self.size)
                if len(raw) != n * self.size:
                    raise Unreadable("ends before its values do")
                if self.kind == "bf":   # bfloat16 is the upper half of a float32
                    wide = bytearray(4 * n)
                    wide[2::4], wide[3::4] = raw[0::2], raw[1::2]
                    yield struct.unpack(f"<{n}f", wide)
                else:
                    yield struct.unpack(f"{self.order}{n}{self.kind}", raw)
                left -= n


def _npz(path: Path) -> dict[str, Tensor | None]:
    out: dict[str, Tensor | None] = {}
    with zipfile.ZipFile(path) as archive:
        members = [m for m in archive.infolist() if m.filename.endswith(".npy")]
        if sum(m.file_size for m in members) > MAX_BYTES:
            raise Unreadable(f"larger than {MAX_BYTES // 1024 ** 3} GiB")
        for member in members:
            with archive.open(member) as stream:
                if stream.read(6) != b"\x93NUMPY":
                    raise Unreadable(f"{member.filename} is not a NumPy array")
                major = stream.read(2)[0]
                size = struct.unpack("<H", stream.read(2))[0] if major == 1 else struct.unpack("<I", stream.read(4))[0]
                if size > MAX_ARRAY_HEADER:
                    raise Unreadable(f"{member.filename}: its header is not one of a NumPy array")
                header = ast.literal_eval(stream.read(size).decode("latin-1"))
                begin = 6 + 2 + (2 if major == 1 else 4) + size
            descr = header["descr"]
            if not isinstance(descr, str) or "O" in descr:
                raise Unreadable(f"{member.filename} holds Python objects, which are not loaded")
            known = FLOATS.get(descr[1:])

            @contextmanager
            def start(member=member, begin=begin):
                with zipfile.ZipFile(path) as again, again.open(member) as stream:
                    stream.read(begin)
                    yield stream

            out[member.filename[:-4]] = known and Tensor(tuple(header["shape"]), *known, ">" if descr[0] == ">" else "<",
                                                         bool(header["fortran_order"]), start)
    return out


def _safetensors(path: Path) -> dict[str, Tensor | None]:
    out: dict[str, Tensor | None] = {}
    if path.stat().st_size > MAX_BYTES:
        raise Unreadable(f"larger than {MAX_BYTES // 1024 ** 3} GiB")
    with path.open("rb") as handle:
        size = struct.unpack("<Q", handle.read(8))[0]
        if size > MAX_HEADER:
            raise Unreadable("its header is not one of a safetensors file")
        header = json_of(handle.read(size))
    for name, entry in header.items():
        if name == "__metadata__":
            continue
        kind = entry["dtype"]
        if kind not in SAFE and kind not in WHOLE:
            raise Unreadable(f"{name} holds values of a kind that is not read ({kind})")

        def start(offset=8 + size + entry["data_offsets"][0]):
            handle = path.open("rb")
            handle.seek(offset)
            return handle

        out[name] = Tensor(tuple(entry["shape"]), *SAFE[kind], "<", False, start) if kind in SAFE else None
    return out


def tensors(path: str | Path) -> dict[str, Tensor | None]:
    """The arrays of a file, None for one that holds whole numbers."""
    path = Path(path)
    try:
        out = _npz(path) if path.suffix.lower() == ".npz" else _safetensors(path)
    except Unreadable:
        raise
    except BROKEN as exc:
        raise Unreadable(f"could not be read: {type(exc).__name__}") from exc
    if not any(out.values()):
        raise Unreadable("holds no array of decimal numbers")
    return out


def _shape(arrays: dict[str, Tensor | None]) -> dict:
    return {name: tensor.shape for name, tensor in arrays.items() if tensor}


def _distance(one: dict, other: dict, sample: list | None = None, stride: int = 1) -> float:
    """How far two sets of the same arrays are from each other; ``sample`` receives a value of the difference in
    ``stride``."""
    total, at = 0.0, 0
    for name, tensor in one.items():
        if tensor is None:
            continue
        against = other[name]
        if tensor.column_first != against.column_first and len(tensor.shape) > 1:
            raise Unreadable(f"{name} is not stored in the same order as in the model sent")
        for mine, its in zip(tensor.chunks(), against.chunks(), strict=True):
            total += math.dist(mine, its) ** 2
            if sample is not None:
                first = -at % stride
                sample.extend(a - b for a, b in zip(mine[first::stride], its[first::stride], strict=True))
                at += len(mine)
    return math.sqrt(total) if math.isfinite(total) else math.nan


def _cosine(size: float, other: float, apart: float) -> float:
    return (size ** 2 + other ** 2 - apart ** 2) / (2 * size * other)


def _digits(name: str) -> list:
    return [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in re.split(r"(\d+)", name) if part]


def _files(folder: Path) -> list[Path]:
    return sorted((p for p in folder.iterdir() if p.is_file() and not p.name.startswith(".")), key=lambda p: _digits(p.name))


def round_folders(root: str | Path) -> list[Path]:
    """The folders of rounds under ``root`` in the order of their numbers, or ``root`` when it is one."""
    root = Path(root)
    inside = sorted((p for p in root.iterdir() if p.is_dir() and any(f.suffix.lower() in SUFFIXES for f in _files(p))),
                    key=lambda p: _digits(p.name))
    return inside or ([root] if any(f.suffix.lower() in SUFFIXES for f in _files(root)) else [])


def read_round(folder: str | Path, habits: dict[str, list[float]] | None = None) -> dict:
    """One round: the size of each update, and what stands out. ``habits``: the sizes each participant had in the
    rounds before, as shares of the median of their round; the ones of this round are added to it."""
    folder, habits = Path(folder), {} if habits is None else habits
    out: dict = {"path": posix_name(folder), "participants": 0, "sizes": {}, "oversized": [], "copies": [], "broken": [],
                 "unchanged": [], "not_read": []}
    sent, updates = None, {}
    for path in _files(folder):
        if path.stem != SENT and path.suffix.lower() not in SUFFIXES:
            out["not_read"].append({"path": posix_name(path), "why": "not a file of arrays this reads (.npz, .safetensors)"})
            continue
        try:
            if path.stem == SENT:
                if path.suffix.lower() not in SUFFIXES:
                    raise Unreadable("not a file of arrays this reads (.npz, .safetensors)")
                sent = tensors(path)
            else:
                out["participants"] += 1
                updates[path.stem] = (path, tensors(path))
        except Unreadable as exc:
            out["not_read"].append({"path": posix_name(path), "why": str(exc)})
    out["sent"] = sent is not None
    if sent is None or not updates:
        return out
    stride = max(1, sum(t.count for t in sent.values() if t) // SAMPLE)
    sizes, samples = {}, {}
    for name, (path, arrays) in updates.items():
        if _shape(arrays) != _shape(sent):
            out["broken"].append({"participant": name, "path": posix_name(path), "why": "shape"})
            continue
        samples[name] = []
        try:
            size = _distance(arrays, sent, samples[name], stride)
        except Unreadable as exc:
            out["not_read"].append({"path": posix_name(path), "why": str(exc)})
            continue
        except BROKEN as exc:
            out["not_read"].append({"path": posix_name(path), "why": f"could not be read: {type(exc).__name__}"})
            continue
        if math.isfinite(size):
            sizes[name] = size
        else:
            out["broken"].append({"participant": name, "path": posix_name(path), "why": "number"})
    moved = {name: size for name, size in sizes.items() if size > 0}
    out["unchanged"] = sorted(set(sizes) - set(moved))
    if len(moved) >= FEWEST:
        middle = statistics.median(moved.values())
        for name, size in moved.items():
            times, before = size / middle, habits.get(name, [])
            usual = statistics.median(before) if len(before) >= HABIT_ROUNDS else None
            out["sizes"][name] = round(times, 3)
            if times > LARGE or (usual and times > HABIT * usual and times > HABIT_ROUND):
                out["oversized"].append({"participant": name, "path": posix_name(updates[name][0]), "times": round(times, 2),
                                         **({"usual": round(usual, 2)} if usual else {})})
            else:               # what stands out is no habit
                habits.setdefault(name, []).append(times)
    out["compared"] = len(moved) >= FEWEST
    out["copies"] = _copies(moved, samples, updates)
    return out


def _copies(sizes: dict[str, float], samples: dict[str, list[float]], updates: dict) -> list[list[str]]:
    """Groups of participants whose updates have one direction, whatever their size."""
    lengths = {name: math.hypot(*samples[name]) for name in sizes}
    groups: list[list[str]] = []
    for name in sizes:
        for group in groups:
            other = group[0]
            if lengths[name] and lengths[other]:
                near = math.sumprod(samples[name], samples[other]) if hasattr(math, "sumprod") else sum(
                    a * b for a, b in zip(samples[name], samples[other], strict=True))
                if near / (lengths[name] * lengths[other]) < 0.99:
                    continue
            if _cosine(sizes[name], sizes[other], _distance(updates[name][1], updates[other][1])) > SAME:
                group.append(name)
                break
        else:
            groups.append([name])
    return [group for group in groups if len(group) > 1]


def read(root: str | Path) -> dict:
    """The rounds of a folder, in their order."""
    root = Path(root)
    if not root.is_dir():
        raise Unreadable("is not a folder" if root.exists() else "does not exist")
    folders = round_folders(root)
    if not folders:
        raise Unreadable("holds no round: a folder per round, with `global.npz` (the model as it was sent) and one "
                         ".npz or .safetensors file per participant")
    habits: dict[str, list[float]] = {}
    return {"path": posix_name(root), "rounds": [read_round(folder, habits) for folder in folders]}
