"""Hostile-archive handling (design.md §8). Header checks AND limits enforced while streaming."""
import os
import posixpath
import stat
import zipfile
from pathlib import Path

from .config import settings

NESTED_EXT = {".zip", ".jar", ".war", ".tar", ".gz", ".tgz", ".7z", ".rar", ".bz2", ".xz"}


class UnsafeArchive(Exception):
    pass


def _check_name(name: str) -> str:
    if "\\" in name or "\x00" in name:
        raise UnsafeArchive("bad characters in path")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise UnsafeArchive("absolute path")
    norm = posixpath.normpath(name)
    if norm == ".." or norm.startswith("../") or "/../" in "/" + norm:
        raise UnsafeArchive("path traversal")
    return norm


def inspect(path: str) -> list[zipfile.ZipInfo]:
    if not zipfile.is_zipfile(path):  # magic bytes, never trust MIME/extension
        raise UnsafeArchive("not a zip file")
    seen: set[str] = set()
    total = 0
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        if len(infos) > settings.zip_max_files:
            raise UnsafeArchive("too many files")
        for i in infos:
            norm = _check_name(i.filename)
            key = norm.lower()
            if key in seen:
                raise UnsafeArchive("duplicate or case-colliding entry")
            seen.add(key)
            if i.flag_bits & 0x1:
                raise UnsafeArchive("encrypted entry")
            mode = i.external_attr >> 16
            if stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise UnsafeArchive("symlink/device entry")
            if not i.is_dir():
                if os.path.splitext(norm)[1].lower() in NESTED_EXT:
                    raise UnsafeArchive("nested archive")
                total += i.file_size
                if i.compress_size and i.file_size / i.compress_size > settings.zip_max_ratio:
                    raise UnsafeArchive("suspicious compression ratio")
        if total > settings.zip_max_total_bytes:
            raise UnsafeArchive("uncompressed size too large")
    return infos


def extract(path: str, dest: str) -> int:
    """Re-inspects, then extracts with a hard byte counter (headers can lie)."""
    infos = inspect(path)
    root = Path(dest).resolve()
    root.mkdir(parents=True, exist_ok=True)
    written = 0
    with zipfile.ZipFile(path) as z:
        for i in infos:
            target = (root / _check_name(i.filename)).resolve()
            if root not in target.parents and target != root:
                raise UnsafeArchive("path escapes destination")
            if i.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, open(target, "xb") as out:
                while chunk := src.read(65536):
                    written += len(chunk)
                    if written > settings.zip_max_total_bytes:
                        raise UnsafeArchive("size limit exceeded while extracting")
                    out.write(chunk)
            os.chmod(target, 0o600)  # no exec bit, ever
    return written
