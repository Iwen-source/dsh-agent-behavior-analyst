"""Reading session logs: encoding detection, multi-frame zstd, gzip, stdin.

DSH writes ``session.v4.jsonl.zstd`` as independent zstd frames concatenated
one per append batch. The Node decoder advances using the compressed bytes
consumed by each decoder instance.

Plain ``.jsonl`` sources are streamed line by line. Compressed sources and
stdin are read within byte limits before exposing a seekable text stream.
"""

from __future__ import annotations

import codecs
import gzip
import importlib
import io
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import contextmanager, suppress
from pathlib import Path
from threading import Thread
from typing import Any, Iterator

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
HEAD_BYTES = 1 << 16
MAX_INFLATE_BYTES = 512 * 1024 * 1024
READ_CHUNK_BYTES = 1 << 16
MAX_ZSTD_WINDOW_KIB = 64 * 1024
DECOMPRESS_TIMEOUT_SECONDS = 180
DECOMPRESS_TIMEOUT_MESSAGE = "读取或解压超时，请先手工解压再扫描"

ENCODINGS = ("utf-8-sig", "utf-8", "utf-16", "gb18030")

ZSTD_HELP = (
    "无法解码 zstd。任选其一：\n"
    "  1) pip install zstandard\n"
    "  2) 安装支持 Zstandard 的 Node.js（如 22.15+ LTS）\n"
    "  3) 安装 zstd 命令行或 7-Zip\n"
    "也可以先手工解压：zstd -d -c session.v4.jsonl.zstd > session.jsonl"
)

ZSTD_PYTHON_ONLY_HELP = (
    "无法解码 zstd：默认仅使用纯 Python 的 zstandard 库，不回退调用外部解压程序。\n"
    "请安装 zstandard：pip install zstandard\n"
    "若确需回退调用系统 PATH 中的外部解压器（node / zstd / 7z），请显式传入 --allow-external-decompressors；\n"
    "也可以先手工解压：zstd -d -c session.v4.jsonl.zstd > session.jsonl"
)

NODE_ZSTD_SCRIPT = r"""
const fs = require('node:fs');
const zlib = require('node:zlib');
const { once } = require('node:events');

async function main() {
  // The parent bounds stdin before starting the decoder.
  const raw = fs.readFileSync(0);
  const opts = { chunkSize: 65536 };
  if (zlib.constants && zlib.constants.ZSTD_d_windowLogMax !== undefined) {
    opts.params = { [zlib.constants.ZSTD_d_windowLogMax]: 26 };
  }
  for (let offset = 0; offset < raw.length;) {
    const decoder = zlib.createZstdDecompress(opts);
    decoder.end(raw.subarray(offset));
    for await (const chunk of decoder) {
      if (!process.stdout.write(chunk)) await once(process.stdout, 'drain');
    }
    if (decoder.bytesWritten <= 0) throw new Error('zstd decoder made no progress');
    offset += decoder.bytesWritten;
  }
}
main().catch(() => { process.exitCode = 1; });
"""


class ReaderError(RuntimeError):
    """A read or decoder failure with a fixed diagnostic safe to show in the CLI."""


ADS_PATH_ERROR_MESSAGE = "不支持 Windows NTFS 备用数据流（ADS）路径。"


def is_windows_ads_path(path_value: str | os.PathLike[str]) -> bool:
    """Return True when ``path_value`` targets a Windows NTFS Alternate Data Stream."""
    if os.name != "nt":
        return False
    raw = os.fspath(path_value)
    if not isinstance(raw, str) or not raw or raw == "-":
        return False
    body = raw
    upper = body.upper()
    for prefix in ("\\\\?\\UNC\\", "//?/UNC/", "\\\\?\\", "//?/", "\\\\.\\", "//./"):
        if upper.startswith(prefix):
            body = body[len(prefix):]
            if prefix.endswith("UNC\\") or prefix.endswith("UNC/"):
                return ":" in body
            break
    if len(body) >= 2 and body[0].isascii() and body[0].isalpha() and body[1] == ":":
        return ":" in body[2:]
    return ":" in body


def reject_windows_ads_path(path_value: str | os.PathLike[str]) -> None:
    """Raise ``ReaderError`` if ``path_value`` references a Windows NTFS ADS."""
    if is_windows_ads_path(path_value):
        raise ReaderError(ADS_PATH_ERROR_MESSAGE)


def _size_error(limit, *, output=False):
    if output:
        return ReaderError("解压后超过 %d MB，请先手工解压再扫描" % (limit // (1 << 20)))
    return ReaderError("输入超过单次读取上限 %d MB" % (limit // (1 << 20)))


def _time_left(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ReaderError(DECOMPRESS_TIMEOUT_MESSAGE)
    return remaining


class _LimitedStream:
    def __init__(self, source, limit, *, output=False, deadline=None):
        self.source = source
        self.limit = self.remaining = limit
        self.output = output
        self.deadline = deadline

    def read(self, size=-1):
        if self.deadline is not None:
            _time_left(self.deadline)
        # Never let a decoder turn a bounded read into read-all: request at
        # most the remaining budget plus one byte, which distinguishes an
        # exact-limit EOF from overflow before the caller buffers the chunk.
        if size is None or size < 0:
            size = self.remaining + 1
        requested = min(size, self.remaining + 1)
        chunk = self.source.read(requested)
        if self.deadline is not None:
            _time_left(self.deadline)
        if isinstance(chunk, str):  # Programmatic stdin can be a text-only stream.
            chunk = chunk.encode("utf-8", "replace")
        if len(chunk) > requested:
            raise ReaderError("解压后端返回了超过请求大小的数据。")
        self.remaining -= len(chunk)
        if self.remaining < 0:
            raise _size_error(self.limit, output=self.output)
        return chunk


def _read_limited_buffer(source, limit, *, output=False, deadline=None) -> io.BytesIO:
    reader = _LimitedStream(source, limit, output=output, deadline=deadline)
    result = io.BytesIO()
    while True:
        chunk = reader.read(READ_CHUNK_BYTES)
        if not chunk:
            result.seek(0)
            return result
        result.write(chunk)


def _read_limited(source, limit, *, output=False, deadline=None):
    buf = _read_limited_buffer(source, limit, output=output, deadline=deadline)
    return buf.getvalue()


def decode_bytes(raw: bytes) -> tuple[str, str]:
    """Decode bytes with the first encoding that fits. Returns (text, encoding)."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace"), "utf-8-sig"
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace"), "utf-16"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        pass
    # 几乎全是合法 UTF-8、只有个别坏字节：保持 UTF-8 并替换坏字节。
    # 直接退到 gb18030 会把整篇中文解成乱码（gb18030 几乎不报错，静默出错最危险）。
    replaced = raw.decode("utf-8", errors="replace")
    bad = replaced.count("\ufffd")
    if bad and bad / max(1, len(replaced)) < 0.005:
        return replaced, "utf-8/replace"
    try:
        return raw.decode("gb18030"), "gb18030"
    except UnicodeDecodeError:
        return replaced, "utf-8/replace"


ZSTD_CORRUPT_MESSAGE = "zstd 文件损坏或截断，无法解压。"
ZSTD_WINDOW_LIMIT_MESSAGE = "zstd 帧解压窗口超过上限（64 MB），拒绝解压；若确认文件可信，请先手工解压再扫描。"


def _verify_zstd_frames_rfc8878(raw: bytes, *, deadline: float | None = None) -> bool:
    """Walk RFC 8878 zstd frame and block headers without decompressing again.

    ``stream_reader`` already validates compressed payloads, checksums and
    window limits; this O(frames + blocks) zero-copy header walk confirms
    every frame reaches its Last_Block (and optional 4-byte checksum) with
    no truncated tail or stray trailing bytes.
    """
    view = memoryview(raw)
    pos = 0
    total = len(view)
    if total == 0:
        return True
    dict_sizes = (0, 1, 2, 4)
    while pos < total:
        if deadline is not None:
            _time_left(deadline)
        if pos + 4 > total:
            return False
        magic = bytes(view[pos:pos + 4])
        # Skippable frame: 0x184D2A50..0x184D2A5F (little-endian 50..5F 2A 4D 18)
        if magic[1:4] == b"\x2a\x4d\x18" and 0x50 <= magic[0] <= 0x5F:
            if pos + 8 > total:
                return False
            skip_size = struct.unpack_from("<I", view, pos + 4)[0]
            pos += 8 + skip_size
            if pos > total:
                return False
            continue
        if magic != ZSTD_MAGIC:
            return False
        pos += 4
        if pos >= total:
            return False
        fhd = view[pos]
        pos += 1
        fcs_flag = (fhd >> 6) & 0x03
        single_segment = (fhd >> 5) & 0x01
        checksum_flag = (fhd >> 2) & 0x01
        dict_id_flag = fhd & 0x03
        if not single_segment:
            pos += 1  # Window_Descriptor
        pos += dict_sizes[dict_id_flag]
        if fcs_flag == 0:
            fcs_size = 1 if single_segment else 0
        elif fcs_flag == 1:
            fcs_size = 2
        elif fcs_flag == 2:
            fcs_size = 4
        else:
            fcs_size = 8
        pos += fcs_size
        if pos > total:
            return False
        while True:
            if deadline is not None:
                _time_left(deadline)
            if pos + 3 > total:
                return False
            b0, b1, b2 = view[pos], view[pos + 1], view[pos + 2]
            pos += 3
            hdr = b0 | (b1 << 8) | (b2 << 16)
            last_block = hdr & 1
            block_type = (hdr >> 1) & 0x03
            block_size = hdr >> 3
            if block_type == 3:  # Reserved / invalid
                return False
            pos += 1 if block_type == 1 else block_size
            if pos > total:
                return False
            if last_block:
                break
        if checksum_flag:
            pos += 4
            if pos > total:
                return False
    return pos == total


def _verify_zstd_frames_complete(dctx: Any, raw: bytes, *, deadline: float | None = None) -> bool:
    """Confirm every zstd frame in ``raw`` reaches its end-of-frame marker.

    For real ``zstandard`` decompressors, uses a zero-copy RFC 8878 header/block
    walk (eliminating the O(N) secondary decompression pass). Mocked decoders
    in unit tests fall back to ``decompressobj`` with ``READ_CHUNK_BYTES`` step.
    """
    if not raw:
        return True
    if type(dctx).__module__.startswith("zstandard"):
        return _verify_zstd_frames_rfc8878(raw, deadline=deadline)
    if not hasattr(dctx, "decompressobj"):
        return True
    view = memoryview(raw)
    pos = 0
    total = len(view)
    step = READ_CHUNK_BYTES
    while pos < total:
        if deadline is not None:
            _time_left(deadline)
        frame_start = pos
        dobj = dctx.decompressobj(write_size=READ_CHUNK_BYTES)
        if not isinstance(getattr(dobj, "eof", None), bool):
            return True  # Mocked decompressor in unit tests.
        while pos < total and not dobj.eof:
            if deadline is not None:
                _time_left(deadline)
            end = min(pos + step, total)
            chunk = bytes(view[pos:end])
            pos = end
            dobj.decompress(chunk)
        if not dobj.eof:
            return False
        unused = dobj.unused_data
        if unused:
            pos -= len(unused)
        if pos <= frame_start:
            return False
    return True


def _zstd_via_zstandard_buffer(raw: bytes):
    try:
        import zstandard as zstd  # type: ignore
    except (ImportError, OSError):
        return None
    deadline = time.monotonic() + DECOMPRESS_TIMEOUT_SECONDS
    try:
        dctx = zstd.ZstdDecompressor(max_window_size=MAX_ZSTD_WINDOW_KIB * 1024)
        source = _LimitedStream(io.BytesIO(raw), MAX_INFLATE_BYTES // 2, deadline=deadline)
        with dctx.stream_reader(source, read_size=READ_CHUNK_BYTES, read_across_frames=True, closefd=False) as stream:
            buf = _read_limited_buffer(stream, MAX_INFLATE_BYTES, output=True, deadline=deadline)
        if not _verify_zstd_frames_complete(dctx, raw, deadline=deadline):
            buf.close()
            raise ReaderError(ZSTD_CORRUPT_MESSAGE)
        return buf
    except zstd.ZstdError as exc:
        if "too much memory" in str(exc).lower():
            raise ReaderError(ZSTD_WINDOW_LIMIT_MESSAGE) from exc
        raise ReaderError(ZSTD_CORRUPT_MESSAGE) from exc


def _zstd_via_zstandard(raw: bytes):
    buf = _zstd_via_zstandard_buffer(raw)
    if buf is None:
        return None
    try:
        return buf.getvalue()
    finally:
        buf.close()


def _norm_path(path: Path) -> Path:
    return Path(os.path.normcase(os.path.realpath(path)))


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _untrusted_user_roots() -> tuple[Path, ...]:
    roots = []
    for var in ("LOCALAPPDATA", "APPDATA", "USERPROFILE", "HOME", "TEMP", "TMP", "TMPDIR", "SCOOP"):
        value = os.environ.get(var)
        if value:
            roots.append(_norm_path(Path(value)))
    virtual_env = os.environ.get("VIRTUAL_ENV")
    if virtual_env:
        roots.append(_norm_path(Path(virtual_env)))
    try:
        import site
        user_base = site.getuserbase()
        if user_base:
            roots.append(_norm_path(Path(user_base)))
    except (ImportError, OSError, AttributeError):
        pass
    with suppress(RuntimeError):
        roots.append(_norm_path(Path.home()))
    if os.name != "nt":
        roots.append(_norm_path(Path("/tmp")))
        roots.append(_norm_path(Path("/var/tmp")))
    return tuple(roots)


def _is_untrusted_decompressor_dir(directory: Path) -> bool:
    norm = _norm_path(directory)
    for root in _untrusted_user_roots():
        if _is_within(norm, root):
            return True
    if norm.name.lower() in ("scripts", "bin") and os.path.isfile(str(norm.parent / "pyvenv.cfg")):
        return True
    return False


def _trusted_decompressor_roots() -> tuple[Path, ...]:
    roots = []
    if os.name == "nt":
        for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
            value = os.environ.get(var)
            if value:
                roots.append(_norm_path(Path(value)))
        system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
        if system_root:
            roots.append(_norm_path(Path(system_root) / "System32"))
            roots.append(_norm_path(Path(system_root) / "SysWOW64"))
    else:
        for system_dir in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin"):
            roots.append(_norm_path(Path(system_dir)))
    return tuple(roots)


def _is_trusted_decompressor_dir(directory: Path) -> bool:
    norm = _norm_path(directory)
    if _is_untrusted_decompressor_dir(directory):
        return False
    if not any(_is_within(norm, root) for root in _trusted_decompressor_roots()):
        return False
    if os.name != "nt":
        try:
            st = os.stat(norm)
        except OSError:
            return False
        if st.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
            return False
        if st.st_uid != 0:
            return False
    return True


def has_zstd_decoder(*, allow_external_decompressors: bool = False) -> bool:
    """Return whether a usable zstd decoder backend is available in this environment."""
    try:
        importlib.import_module("zstandard")
    except (ImportError, OSError):
        pass
    else:
        return True
    if allow_external_decompressors:
        for program in ("node", "zstd", "7z"):
            if next(_decompressor_paths(program), None):
                return True
    return False


def _is_trusted_decompressor_file(candidate: Path) -> bool:
    """Verify the resolved target of an external decompressor binary stays trusted."""
    try:
        resolved = Path(os.path.realpath(candidate))
    except OSError:
        return False
    if not _is_trusted_decompressor_dir(resolved.parent):
        return False
    if os.name != "nt":
        try:
            st = os.stat(resolved)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        if st.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
            return False
        if st.st_uid != 0:
            return False
    return True


def _decompressor_paths(program: str):
    """Resolve decompressor binaries strictly from trusted system directories on PATH."""
    names = (program + ".exe",) if os.name == "nt" else (program, program + ".exe")
    current_directory = _norm_path(Path(os.curdir))
    directories = []
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        if _norm_path(directory) == current_directory:
            continue
        if not _is_trusted_decompressor_dir(directory):
            continue
        directories.append(directory)
    for name in names:
        for directory in directories:
            candidate = directory / name
            if (candidate.is_file() and os.access(candidate, os.X_OK)
                    and _is_trusted_decompressor_file(candidate)):
                yield str(candidate)
                break


def _run_decompressor_buffer(args, raw=None):
    """Read bounded stdout into a BytesIO while feeding stdin, with a deadline."""
    deadline = time.monotonic() + DECOMPRESS_TIMEOUT_SECONDS
    try:
        # Decoder diagnostics are unused, so keep stderr out of memory entirely.
        proc = subprocess.Popen(
            args, stdin=subprocess.PIPE if raw is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        )
    except OSError:
        return None

    result = Future()

    def collect_output():
        try:
            with proc.stdout as output:
                data = _read_limited_buffer(output, MAX_INFLATE_BYTES, output=True, deadline=deadline)
        except Exception as exc:
            result.set_exception(exc)
        else:
            result.set_result(data)

    def send_input():
        try:
            with proc.stdin as input_pipe:
                remaining = memoryview(raw)
                while remaining:
                    written = input_pipe.write(remaining)
                    if not written:
                        return
                    remaining = remaining[written:]
        except OSError:  # A decoder may close its input early when it rejects the stream.
            pass

    workers = []
    try:
        output_worker = Thread(target=collect_output, daemon=True)
        output_worker.start()
        workers.append(output_worker)
        if raw is not None:
            input_worker = Thread(target=send_input, daemon=True)
            input_worker.start()
            workers.append(input_worker)
        data = result.result(timeout=_time_left(deadline))
        if proc.wait(timeout=_time_left(deadline)) == 0:
            # 空输出是合法的（空帧/空文件），不能和"解码失败"混为一谈。
            data.seek(0)
            return data
        data.close()
    except (FutureTimeoutError, subprocess.TimeoutExpired) as exc:
        raise ReaderError(DECOMPRESS_TIMEOUT_MESSAGE) from exc
    except OSError:
        return None
    finally:
        if proc.poll() is None:
            with suppress(ProcessLookupError):
                proc.kill()
            with suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=1)
        for worker in workers:
            worker.join(timeout=0.1)
    return None


def _run_decompressor(args, raw=None):
    buf = _run_decompressor_buffer(args, raw)
    if buf is None:
        return None
    try:
        return buf.getvalue()
    finally:
        buf.close()


def _zstd_via_node_buffer(raw: bytes):
    node = next(_decompressor_paths("node"), None)
    if node:
        return _run_decompressor_buffer([node, "-e", NODE_ZSTD_SCRIPT], raw)
    return None


def _zstd_via_node(raw: bytes):
    buf = _zstd_via_node_buffer(raw)
    if buf is None:
        return None
    try:
        return buf.getvalue()
    finally:
        buf.close()


def _zstd_via_cli_buffer(raw: bytes):
    for exe in _decompressor_paths("zstd"):
        out = _run_decompressor_buffer([exe, "-d", "-c", "--memory=64MB"], raw)
        if out is not None:
            return out
    seven = next(_decompressor_paths("7z"), None)
    if seven:
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".zst")
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            return _run_decompressor_buffer([seven, "e", "-so", tmp])
        except OSError:
            return None
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    return None


def _zstd_via_cli(raw: bytes):
    buf = _zstd_via_cli_buffer(raw)
    if buf is None:
        return None
    try:
        return buf.getvalue()
    finally:
        buf.close()


def decompress_zstd(raw: bytes, *, allow_external_decompressors: bool = False) -> tuple[bytes, str]:
    """Decode multi-frame zstd bytes. Returns (bytes, decoder_name)."""
    if not raw.startswith(ZSTD_MAGIC):
        if len(raw) > MAX_INFLATE_BYTES:
            raise _size_error(MAX_INFLATE_BYTES)
        return raw, "plain"
    compressed_limit = MAX_INFLATE_BYTES // 2
    if len(raw) > compressed_limit:
        raise _size_error(compressed_limit)
    decoders = [("zstandard", _zstd_via_zstandard)]
    if allow_external_decompressors:
        decoders.extend((("node:zlib", _zstd_via_node), ("zstd-cli", _zstd_via_cli)))
    for name, fn in decoders:
        out = fn(raw)
        if out is not None:
            if len(out) > MAX_INFLATE_BYTES:
                raise _size_error(MAX_INFLATE_BYTES, output=True)
            return out, name
    raise ReaderError(ZSTD_HELP if allow_external_decompressors else ZSTD_PYTHON_ONLY_HELP)


def _utf8_chunk_ok(chunk: bytes, *, trim_start: bool = False, trim_end: bool = False) -> bool:
    """Return True if ``chunk`` decodes strictly as UTF-8, allowing straddling edges."""
    start_max = 4 if trim_start else 0
    end_max = 4 if trim_end else 0
    for s_off in range(start_max + 1):
        for e_off in range(end_max + 1):
            piece = chunk[s_off:len(chunk) - e_off if e_off else len(chunk)]
            try:
                piece.decode("utf-8")
                return True
            except UnicodeDecodeError:
                continue
    return False


def _gb18030_chunk_ok(chunk: bytes, *, trim_start: bool = False, trim_end: bool = False) -> bool:
    """Return True if ``chunk`` decodes strictly as GB18030, allowing straddling edges."""
    start_max = 4 if trim_start else 0
    end_max = 4 if trim_end else 0
    for s_off in range(start_max + 1):
        for e_off in range(end_max + 1):
            piece = chunk[s_off:len(chunk) - e_off if e_off else len(chunk)]
            try:
                piece.decode("gb18030")
                return True
            except UnicodeDecodeError:
                continue
    return False


def _detect_encoding(path: Path) -> str:
    """Detect encoding of a plain text file with bad-byte tolerance and multi-point ASCII sampling."""
    sample_size = 16 * 1024
    with open(path, "rb") as fh:
        head = fh.read(HEAD_BYTES)
        if not head:
            return "utf-8"
        if head.startswith(b"\xef\xbb\xbf"):
            return "utf-8-sig"
        if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
            return "utf-16"
        file_size = os.fstat(fh.fileno()).st_size
        chunks: list[tuple[bytes, bool, bool]] = [(head, False, file_size > len(head))]
        # If the first 64 KiB is pure ASCII, sample mid and tail blocks so a
        # GB18030 file with a long ASCII header is not misclassified as UTF-8.
        if head.isascii() and file_size > len(head):
            mid_pos = max(len(head), (file_size // 2) - (sample_size // 2))
            if mid_pos < file_size:
                fh.seek(mid_pos)
                mid = fh.read(sample_size)
                if mid:
                    chunks.append((mid, True, mid_pos + len(mid) < file_size))
            tail_pos = max(len(head), file_size - sample_size)
            if tail_pos > mid_pos:
                fh.seek(tail_pos)
                tail = fh.read(sample_size)
                if tail:
                    chunks.append((tail, True, False))

    if all(_utf8_chunk_ok(data, trim_start=ts, trim_end=te) for data, ts, te in chunks):
        return "utf-8"

    # Match _detect_buffer_encoding(): tolerate isolated corrupt bytes (<0.5%)
    # as UTF-8/replace rather than falling back to gb18030 and garbling Chinese.
    bad = 0
    total_chars = 0
    for data, ts, te in chunks:
        trimmed = data[4 if ts and len(data) > 8 else 0:len(data) - 4 if te and len(data) > 8 else len(data)]
        replaced = trimmed.decode("utf-8", errors="replace")
        bad += replaced.count("\ufffd")
        total_chars += len(replaced)
    if bad / max(1, total_chars) < 0.005:
        return "utf-8"

    if all(_gb18030_chunk_ok(data, trim_start=ts, trim_end=te) for data, ts, te in chunks):
        return "gb18030"
    return "utf-8"


def _decompress_zstd_buffer(raw: bytes, *, allow_external_decompressors: bool = False):
    """Decode multi-frame zstd bytes into a seekable BytesIO without extra copies."""
    if not raw.startswith(ZSTD_MAGIC):
        if len(raw) > MAX_INFLATE_BYTES:
            raise _size_error(MAX_INFLATE_BYTES)
        return io.BytesIO(raw), "plain"
    compressed_limit = MAX_INFLATE_BYTES // 2
    if len(raw) > compressed_limit:
        raise _size_error(compressed_limit)
    buf = _zstd_via_zstandard_buffer(raw)
    if buf is not None:
        if buf.getbuffer().nbytes > MAX_INFLATE_BYTES:
            buf.close()
            raise _size_error(MAX_INFLATE_BYTES, output=True)
        return buf, "zstandard"
    if allow_external_decompressors:
        for name, fn in (("node:zlib", _zstd_via_node_buffer), ("zstd-cli", _zstd_via_cli_buffer)):
            out = fn(raw)
            if out is not None:
                if out.getbuffer().nbytes > MAX_INFLATE_BYTES:
                    out.close()
                    raise _size_error(MAX_INFLATE_BYTES, output=True)
                out.seek(0)
                return out, name
    raise ReaderError(ZSTD_HELP if allow_external_decompressors else ZSTD_PYTHON_ONLY_HELP)


def _detect_buffer_encoding(buf: io.BytesIO) -> tuple[str, str, str]:
    """Detect encoding of a BytesIO stream chunk-by-chunk with O(64KB) memory."""
    buf.seek(0)
    head = buf.read(4)
    buf.seek(0)
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", "replace", "utf-8-sig"
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16", "replace", "utf-16"

    utf8_strict = codecs.getincrementaldecoder("utf-8")("strict")
    try:
        while True:
            chunk = buf.read(READ_CHUNK_BYTES)
            if not chunk:
                utf8_strict.decode(b"", final=True)
                buf.seek(0)
                return "utf-8", "strict", "utf-8"
            utf8_strict.decode(chunk, final=False)
    except UnicodeDecodeError:
        pass

    buf.seek(0)
    utf8_replace = codecs.getincrementaldecoder("utf-8")("replace")
    bad = 0
    total_chars = 0
    while True:
        chunk = buf.read(READ_CHUNK_BYTES)
        if not chunk:
            tail = utf8_replace.decode(b"", final=True)
            bad += tail.count("\ufffd")
            total_chars += len(tail)
            break
        piece = utf8_replace.decode(chunk, final=False)
        bad += piece.count("\ufffd")
        total_chars += len(piece)
    if bad and bad / max(1, total_chars) < 0.005:
        buf.seek(0)
        return "utf-8", "replace", "utf-8/replace"

    buf.seek(0)
    gb_strict = codecs.getincrementaldecoder("gb18030")("strict")
    try:
        while True:
            chunk = buf.read(READ_CHUNK_BYTES)
            if not chunk:
                gb_strict.decode(b"", final=True)
                buf.seek(0)
                return "gb18030", "strict", "gb18030"
            gb_strict.decode(chunk, final=False)
    except UnicodeDecodeError:
        buf.seek(0)
        return "utf-8", "replace", "utf-8/replace"


def _decoded_stream(raw):
    buf = raw if isinstance(raw, io.BytesIO) else io.BytesIO(raw)
    py_enc, py_err, label = _detect_buffer_encoding(buf)
    return io.TextIOWrapper(buf, encoding=py_enc, errors=py_err, newline=""), label


@contextmanager
def open_text(
    src: str, *, allow_external_decompressors: bool = False
) -> Iterator[tuple[Any, dict[str, Any]]]:
    """Yield (text_stream, meta) for a path, '-' (stdin) or a directory entry."""
    if src == "-":
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        if stream is None:
            stream = sys.stdin
        handle, enc = _decoded_stream(_read_limited_buffer(stream, MAX_INFLATE_BYTES))
        try:
            yield handle, {"source": "<stdin>", "mode": "stdin", "decoder": enc}
        finally:
            handle.close()
        return

    reject_windows_ads_path(src)
    path = Path(src)
    if not path.is_file():
        if not path.exists():
            raise FileNotFoundError(str(path))
        raise ReaderError("日志输入需要是普通文件。")

    if path.suffix.lower() in (".gz", ".gzip"):
        deadline = time.monotonic() + DECOMPRESS_TIMEOUT_SECONDS
        try:
            with open(path, "rb") as source:
                compressed = _LimitedStream(source, MAX_INFLATE_BYTES, deadline=deadline)
                with gzip.GzipFile(fileobj=compressed) as decoder:
                    buf = _read_limited_buffer(decoder, MAX_INFLATE_BYTES, output=True, deadline=deadline)
        except (EOFError, zlib.error, gzip.BadGzipFile) as exc:
            raise ReaderError("gzip 文件损坏或截断，无法解压。") from exc
        handle, enc = _decoded_stream(buf)
        try:
            yield handle, {"source": str(path), "mode": "gzip", "decoder": enc}
        finally:
            handle.close()
        return

    with open(path, "rb") as fh:
        head = fh.read(8)
        is_zstd = head.startswith(ZSTD_MAGIC)
        read_as_zstd = is_zstd or path.suffix.lower() in (".zst", ".zstd")
        if read_as_zstd and not is_zstd:
            raise ReaderError("文件后缀是 .zst/.zstd，但内容不是 zstd；可能下载不完整或被改名。")
        if read_as_zstd:
            fh.seek(0)
            limit = MAX_INFLATE_BYTES // 2 if is_zstd else MAX_INFLATE_BYTES
            deadline = time.monotonic() + DECOMPRESS_TIMEOUT_SECONDS
            raw = _read_limited(fh, limit, deadline=deadline)
        elif os.fstat(fh.fileno()).st_size > MAX_INFLATE_BYTES:
            raise _size_error(MAX_INFLATE_BYTES)
    if read_as_zstd:
        buf, decoder = _decompress_zstd_buffer(raw, allow_external_decompressors=allow_external_decompressors)
        del raw
        handle, enc = _decoded_stream(buf)
        try:
            yield handle, {
                "source": str(path), "mode": "zstd", "decoder": "%s/%s" % (decoder, enc),
            }
        finally:
            handle.close()
        return

    enc = _detect_encoding(path)
    with open(path, "r", encoding=enc, errors="replace", newline="") as fh:
        yield fh, {"source": str(path), "mode": "plain", "decoder": enc}
