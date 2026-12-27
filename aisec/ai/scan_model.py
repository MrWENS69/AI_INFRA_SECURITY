"""Model files that run code when they are loaded: static analysis, the file is never loaded.

Pickle-based formats (PyTorch ``.pt`` / ``.pth`` / ``.bin`` / ``.ckpt``, joblib, ``.pkl``, NumPy object arrays) can
call any Python function while loading. Malicious models have been published on model hubs. This module walks the
pickle opcodes with ``pickletools`` (which only decodes them) and lists the callables the file would import, for
plain pickles, the pickles inside PyTorch zip archives (``*/data.pkl``), legacy PyTorch files (several pickles in a
row) and ``.npy`` / ``.npz`` object arrays.

- A callable that runs commands, code or network access (``os.system``, ``subprocess.*``, ``builtins.eval`` /
  ``exec`` / ``__import__``, ``runpy``, ``socket``...) is reported as critical.
- An import outside what model files legitimately use (torch storages and rebuild helpers, numpy, collections,
  plain builtins...) is reported for review.
- Keras models (`.keras` zip, legacy `.h5`/HDF5) run arbitrary Python on load when they carry a Lambda layer;
  the layer configuration is read (JSON, never Keras) and reported.
- safetensors and GGUF cannot run code on load; their header is checked for sanity, and the GGUF metadata (architecture, name, counts) is read for the inventory.

Nothing here imports torch, numpy or the pickled modules.
"""
from __future__ import annotations

import fnmatch
import io
import pickletools
import struct
import time
import zipfile
from pathlib import Path

from aisec.core.targets import TooMuch, json_of, posix_name, present

FORMAT = "aisec-model-scan/1"
EXTENSIONS = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".bin", ".ckpt", ".npy", ".npz", ".safetensors", ".gguf",
              ".dat", ".model", ".sav", ".keras", ".h5", ".hdf5"}
PY2_NAMES = {"__builtin__": "builtins", "copy_reg": "copyreg", "exceptions": "builtins", "cPickle": "pickle",
             "commands": "subprocess", "urllib2": "urllib.request", "httplib": "http.client"}
PICKLE_SUFFIXES = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".bin", ".ckpt", ".dat", ".model", ".sav"}
MAX_PICKLE = 512 * 1024 * 1024

DANGEROUS_MODULES = {"os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "runpy", "pty", "webbrowser",
                     "requests", "urllib", "urllib.request", "urllib2", "http.client", "httplib", "ftplib", "telnetlib",
                     "smtplib", "code", "codeop", "importlib", "ctypes", "multiprocessing", "asyncio", "marshal",
                     "types", "pickle", "_pickle", "dill", "cloudpickle", "commands", "platform", "pdb", "bdb",
                     "timeit", "trace", "profile", "cProfile", "zipimport", "pip", "setuptools",
                     "distutils", "builtins.__import__"}
DANGEROUS_BUILTINS = {"eval", "exec", "execfile", "compile", "__import__", "open", "getattr", "setattr", "delattr",
                      "apply", "input", "breakpoint", "globals", "locals", "vars", "memoryview", "help", "exit", "quit"}
SAFE_PREFIXES = ("torch._utils.", "torch._tensor.", "torch.nn.parameter.", "torch.serialization._get_layout",
                 "collections.OrderedDict", "collections.defaultdict", "collections.Counter", "numpy.core.multiarray.",
                 "numpy._core.multiarray.", "numpy.ndarray", "numpy.dtype", "numpy.core.numeric._frombuffer",
                 "numpy._core.numeric._frombuffer", "numpy.random._pickle.", "_codecs.encode", "copyreg._reconstructor",
                 "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.complex", "builtins.bytearray",
                 "builtins.range", "builtins.dict", "builtins.list", "builtins.tuple", "builtins.int",
                 "builtins.float", "builtins.str", "builtins.bytes", "builtins.bool", "builtins.object",
                 "__builtin__.set", "__builtin__.frozenset", "__builtin__.slice", "__builtin__.complex",
                 "datetime.", "decimal.Decimal", "fractions.Fraction", "uuid.UUID", "pathlib.PosixPath",
                 "torch.Size", "torch.device", "argparse.Namespace", "sklearn.", "scipy.sparse.", "joblib.numpy_pickle.",
                 "xgboost.", "lightgbm.")
TORCH_STORAGES = {"Storage", "UntypedStorage", "TypedStorage"} | {
    f"{t}Storage" for t in ("Float", "Double", "Half", "BFloat16", "Long", "Int", "Short", "Char", "Byte", "Bool",
                            "ComplexFloat", "ComplexDouble", "QInt8", "QUInt8", "QInt32", "QUInt4x2", "QUInt2x4")}
TORCH_DTYPES = {"float32", "float64", "float16", "bfloat16", "int64", "int32", "int16", "int8", "uint8", "bool",
                "complex64", "complex128", "float", "double", "half", "long", "int", "short"}


def classify(module: str, name: str) -> str:
    """"dangerous", "safe" or "unknown" for one imported callable."""
    full = f"{module}.{name}"
    top = module.split(".")[0]
    if module in ("builtins", "__builtin__") and name in DANGEROUS_BUILTINS:
        return "dangerous"
    if module in DANGEROUS_MODULES or top in DANGEROUS_MODULES or full in DANGEROUS_MODULES:
        return "dangerous"
    if name in ("system", "popen", "spawn", "execv", "execve", "execl", "fork", "check_output", "run", "Popen",
                "call") and top in ("os", "posix", "nt", "subprocess", "commands", "pty"):
        return "dangerous"
    if module == "torch" and (name in TORCH_STORAGES or name in TORCH_DTYPES or name in ("Size", "device", "dtype")):
        return "safe"
    if any(full == p or full.startswith(p) for p in SAFE_PREFIXES):
        return "safe"
    return "unknown"


def pickle_imports(data: bytes) -> tuple[list[tuple[str, str]], str | None]:
    """Imports of every pickle in ``data`` (several in a row in legacy PyTorch files), and an error if decoding
    stopped early. Strings pushed on the stack and memoized are tracked so STACK_GLOBAL is resolved."""
    imports: list[tuple[str, str]] = []
    pos, error = 0, None
    while pos < len(data):
        stream = io.BytesIO(data[pos:])
        stack: list = []
        memo: dict[int, object] = {}
        try:
            end = None
            for op, arg, offset in pickletools.genops(stream):
                name = op.name
                if name in ("GLOBAL", "INST"):
                    module, _, attr = str(arg).partition(" ")
                    imports.append((module, attr))
                    stack.append(f"{module}.{attr}")
                elif name == "STACK_GLOBAL":
                    attr = stack.pop() if stack else ""
                    module = stack.pop() if stack else ""
                    imports.append((str(module), str(attr)))
                    stack.append(f"{module}.{attr}")
                elif name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING",
                              "SHORT_BINSTRING"):
                    stack.append(arg)
                elif name == "MEMOIZE":
                    memo[len(memo)] = stack[-1] if stack else None
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[int(arg)] = stack[-1] if stack else None
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo.get(int(arg)))
                elif name == "STOP":
                    end = offset + 1
                    break
                else:
                    stack.append(None)
            if end is None:
                break
            pos += end
            while pos < len(data) and data[pos:pos + 1] in (b"\n", b"\r", b" "):
                pos += 1
            if pos < len(data) and data[pos:pos + 1] != b"\x80":   # what follows is tensor data, not a pickle
                break
        except Exception as exc:  # noqa: BLE001 - a malformed pickle is reported, not raised
            error = f"{type(exc).__name__}: {str(exc)[:120]}"
            break
    return imports, error


def _npy_pickle(data: bytes) -> bytes | None:
    """The pickle after the header of an .npy object array, if any. Returns None for a truncated or malformed file
    rather than raising, so a hostile .npy cannot crash the scan."""
    if not data.startswith(b"\x93NUMPY") or len(data) < 10:
        return None
    try:
        major = data[6]
        prefix = 10 if major == 1 else 12
        length = struct.unpack("<H", data[8:10])[0] if major == 1 else struct.unpack("<I", data[8:12])[0]
        start = prefix + length
        if start > len(data):
            return None
        header = data[prefix:start].decode("latin1")
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return data[start:] if "'descr': '|O'" in header or '"descr": "|O"' in header else None


def _safetensors(path: Path) -> str | None:
    """Header sanity: only the header is read, offsets are checked against the file size."""
    size = path.stat().st_size
    if size < 8:
        return "file too short"
    with path.open("rb") as fh:
        n = struct.unpack("<Q", fh.read(8))[0]
        if n > size - 8 or n > 100 * 1024 * 1024:
            return "header length larger than the file"
        try:
            header = json_of(fh.read(n))
        except TooMuch as exc:
            return f"header is {exc}"
        except ValueError:
            return "header is not JSON"
    body = size - 8 - n
    if not isinstance(header, dict):
        return "header is not the one of a safetensors file"
    for key, t in header.items():
        if key == "__metadata__":
            continue
        try:
            start, end = t.get("data_offsets") or [0, 0]
            inside = 0 <= start <= end <= body
        except (AttributeError, TypeError, ValueError):
            return f"tensor {key} is not described as a tensor"
        if not inside:
            return f"tensor {key} points outside the file"
    return None


_GGUF_SCALAR = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}  # GGUF value-type -> byte size
_GGUF_STRING, _GGUF_ARRAY = 8, 9


def _gguf_meta(data: bytes) -> dict | None:
    """Read a GGUF header without loading tensors: version, tensor and metadata counts, and the string metadata
    values (``general.architecture``, ``general.name``, ...). Bounds-checked: a truncated or malformed header returns
    an ``{"error": ...}`` dict, never raises. Only the header prefix is read, so metadata past it may be missing."""
    try:
        if data[:4] != b"GGUF" or len(data) < 24:
            return {"error": "truncated GGUF header"}
        version, = struct.unpack_from("<I", data, 4)
        tensor_count, kv_count = struct.unpack_from("<QQ", data, 8)
        meta: dict = {"version": version, "tensor_count": tensor_count, "metadata_kv_count": kv_count, "kv": {}}
        if version not in (2, 3) or kv_count > 1_000_000 or tensor_count > 10_000_000:
            meta["error"] = "implausible GGUF counts"
            return meta
        pos = 24

        def read_string(p: int) -> tuple[str, int]:
            (n,) = struct.unpack_from("<Q", data, p)
            p += 8
            if n > 64 * 1024 or p + n > len(data):
                raise ValueError("string past the buffer")
            return data[p:p + n].decode("utf-8", "replace"), p + n

        def skip_value(p: int, vtype: int, depth: int = 0) -> int:
            if depth > 4:
                raise ValueError("array nested too deep")
            if vtype in _GGUF_SCALAR:
                return p + _GGUF_SCALAR[vtype]
            if vtype == _GGUF_STRING:
                (n,) = struct.unpack_from("<Q", data, p)
                return p + 8 + n
            if vtype == _GGUF_ARRAY:
                elem, count = struct.unpack_from("<IQ", data, p)
                p += 12
                if count > 10_000_000:
                    raise ValueError("array too long")
                for _ in range(count):
                    p = skip_value(p, elem, depth + 1)
                return p
            raise ValueError(f"unknown value type {vtype}")

        for _ in range(min(kv_count, 4096)):     # the general.* keys are at the front; a bounded walk is enough
            if pos + 8 > len(data):
                break
            key, pos = read_string(pos)
            (vtype,) = struct.unpack_from("<I", data, pos)
            pos += 4
            if vtype == _GGUF_STRING:
                value, pos = read_string(pos)
                if key.startswith("general.") and len(meta["kv"]) < 32:
                    meta["kv"][key] = value[:200]
            else:
                pos = skip_value(pos, vtype)
        return meta
    except (struct.error, ValueError, IndexError, UnicodeDecodeError) as exc:
        return {"error": f"malformed GGUF header: {exc}"}


def _read(path: Path) -> bytes:
    with path.open("rb") as fh:
        return fh.read(MAX_PICKLE)


def _keras_lambdas(config: bytes) -> list[str]:
    """Names of the Lambda layers in a Keras model config (JSON). A Lambda layer carries serialized Python that Keras
    runs when the model is loaded (``safe_mode=False``); its presence is the signal, whatever the code does.
    TooMuch for one that cannot be followed: another version of Python may well load it."""
    try:
        doc = json_of(config)
    except TooMuch:
        raise
    except (ValueError, TypeError):
        return []
    found: list[str] = []
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if node.get("class_name") == "Lambda":
                name = ""
                cfg = node.get("config")
                if isinstance(cfg, dict):
                    name = str(cfg.get("name") or "")
                found.append(name or "lambda")
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _hdf5_keras_lambdas(data: bytes) -> list[str]:
    """Legacy Keras ``.h5``: the model architecture is stored as a ``model_config`` JSON attribute. Without an HDF5
    parser, find that JSON by its braces and read the Lambda layers from it (a bounded, best-effort scan)."""
    marker = data.find(b"model_config")
    if marker == -1:
        return []
    start = data.find(b"{", marker)
    if start == -1:
        return []
    depth, end, in_str, esc = 0, -1, False, False
    for i in range(start, min(len(data), start + 8 * 1024 * 1024)):
        c = data[i]
        if in_str:
            if esc:
                esc = False
            elif c == 0x5C:
                esc = True
            elif c == 0x22:
                in_str = False
        elif c == 0x22:
            in_str = True
        elif c == 0x7B:
            depth += 1
        elif c == 0x7D:
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    return _keras_lambdas(data[start:end]) if end != -1 else []


def _layers(entry: dict, read, data: bytes) -> None:
    """The Lambda layers ``read`` finds in a model's configuration, or that they were not looked at."""
    try:
        entry["keras_lambda"] = read(data)
    except TooMuch as exc:
        entry["error"] = f"its configuration is {exc}: the layers were not looked at"


def _unsafe_member(name: str) -> bool:
    """A zip member that would be written outside the extraction directory: an absolute path, a Windows drive, or a
    ``..`` path segment (either separator). Unpacking such an archive is a zip-slip overwrite."""
    n = name.replace("\\", "/")
    if n.startswith("/") or (len(n) > 1 and n[1] == ":"):
        return True
    return any(part == ".." for part in n.split("/"))


def scan_file(path: Path) -> dict:
    entry: dict = {"path": posix_name(path), "size": path.stat().st_size, "pickles": [], "imports": [], "error": None,
                   "keras_lambda": [], "path_traversal": [], "gguf": None}
    with path.open("rb") as fh:
        head = fh.read(16)
    blobs: list[tuple[str, bytes]] = []
    if head[:4] == b"PK\x03\x04":
        try:
            # opened from the file: the index is read from the end and only the pickle members are read, so a
            # multi-GB checkpoint is analyzed without being held in memory
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
                is_keras = path.suffix == ".keras" or "config.json" in names and "metadata.json" in names
                entry["format"] = ("pytorch-zip" if any(n.endswith("/data.pkl") or n == "data.pkl" for n in names)
                                   else "keras" if is_keras else "npz" if path.suffix == ".npz" else "zip")
                if is_keras and "config.json" in names:
                    if z.getinfo("config.json").file_size > MAX_PICKLE:
                        entry["error"] = f"its config.json is larger than {MAX_PICKLE >> 20} MiB: the layers were not looked at"
                    else:
                        _layers(entry, _keras_lambdas, z.read("config.json"))
                entry["path_traversal"] = [n for n in names if _unsafe_member(n)]
                for n in names:
                    info = z.getinfo(n)
                    if info.file_size > MAX_PICKLE:
                        continue
                    if n.endswith(".pkl") or n.endswith(".pickle"):
                        blobs.append((n, z.read(n)))
                    elif n.endswith(".npy"):
                        inner = _npy_pickle(z.read(n))
                        if inner:
                            blobs.append((n, inner))
        except zipfile.BadZipFile as exc:
            entry["error"] = f"bad zip: {exc}"
    elif head.startswith(b"\x93NUMPY"):
        entry["format"] = "npy"
        inner = _npy_pickle(_read(path))
        if inner:
            blobs.append((path.name, inner))
    elif head[:4] == b"GGUF":
        entry["format"] = "gguf"
        with path.open("rb") as fh:
            entry["gguf"] = _gguf_meta(fh.read(4 * 1024 * 1024))   # the metadata KV block is at the start of the file
    elif head[:8] == b"\x89HDF\r\n\x1a\n":
        entry["format"] = "keras-hdf5"
        with path.open("rb") as fh:
            _layers(entry, _hdf5_keras_lambdas, fh.read(16 * 1024 * 1024))          # model_config lives in the header
    elif path.suffix == ".safetensors":
        entry["format"] = "safetensors"
        entry["error"] = _safetensors(path)
    elif path.suffix.lower() in PICKLE_SUFFIXES and (head[:1] == b"\x80" or head[:1] in (b"(", b"c", b"]", b"}")):
        entry["format"] = "legacy-pytorch" if path.suffix in (".pt", ".pth", ".bin", ".ckpt") else "pickle"
        blobs.append((path.name, _read(path)))     # the pickles come first; tensor bytes after them are not needed
    else:
        entry["format"] = "unknown"
    counts: dict[tuple[str, str], int] = {}
    for member, blob in blobs:
        imports, error = pickle_imports(blob)
        entry["pickles"].append({"member": member, "error": error})
        for module, attr in imports:
            imp = (PY2_NAMES.get(module, module), attr)   # what the unpickler imports (fix_imports maps them)
            counts[imp] = counts.get(imp, 0) + 1
    entry["imports"] = [{"module": m, "name": n, "count": c, "class": classify(m, n)}
                        for (m, n), c in sorted(counts.items())]
    return entry


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", "dist", "build"}


def discover(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> list[Path]:
    """Model files; ``exclude``: globs on paths relative to the folder given (``tests/fixtures/*``)."""
    present(paths)      # a path that is not there is not a project with nothing to report
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            out += sorted(f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in EXTENSIONS
                          and not SKIP_DIRS & set(f.relative_to(p).parts)
                          and not any(fnmatch.fnmatch(f.relative_to(p).as_posix(), pat) for pat in exclude))
        elif p.is_file():
            out.append(p)
    return out


def scan(paths: list[str | Path], exclude: tuple[str, ...] = ()) -> dict:
    return {"format": FORMAT, "collected_at": int(time.time()),
            "files": [scan_file(f) for f in discover(paths, tuple(exclude))]}
