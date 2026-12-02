"""Reading session logs: encoding detection, multi-frame zstd, gzip, stdin.

DSH writes ``session.v4.jsonl.zstd`` as *many* independent zstd frames
concatenated (one frame per append batch).  Streaming decoders — including
Node's ``zlib.createZstdDecompress`` — stop after the first frame or raise
``ZSTD_error_prefix_unknown``.  We therefore split on the frame magic and
decode frame by frame, merging neighbours when a segment is not a real frame.

Plain ``.jsonl`` sources are streamed line by line; compressed sources are
decompressed whole (with a size guard) because random access is not available.
"""

from __future__ import annotations

import gzip
import io
import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
HEAD_BYTES = 1 << 16
MAX_INFLATE_BYTES = 512 * 1024 * 1024

ENCODINGS = ("utf-8-sig", "utf-8", "utf-16", "gb18030")

ZSTD_HELP = (
    "无法解码 zstd。任选其一：\n"
    "  1) pip install zstandard\n"
    "  2) 安装 Node.js 18+（脚本会调用 node:zlib）\n"
    "  3) 安装 zstd 命令行或 7-Zip\n"
    "也可以先手工解压：zstd -d -c session.v4.jsonl.zstd > session.jsonl"
)

NODE_ZSTD_SCRIPT = r"""
const fs = require('fs'), zlib = require('zlib');
const raw = fs.readFileSync(0);
const M = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
let idx = [], i = 0;
while ((i = raw.indexOf(M, i)) !== -1) { idx.push(i); i += 4; }
if (idx.length <= 1) {
  process.stdout.write(zlib.zstdDecompressSync(raw));
} else {
  const parts = [];
  for (let k = 0; k < idx.length; k++) {
    let seg = null, lastErr = null;
    for (let j = k; j < idx.length; j++) {
      const end = j + 1 < idx.length ? idx[j + 1] : raw.length;
      try { seg = zlib.zstdDecompressSync(raw.subarray(idx[k], end)); break; }
      catch (e) { lastErr = e; }
    }
    if (seg === null) { throw lastErr || new Error('no frame'); }
    parts.push(seg);
  }
  process.stdout.write(Buffer.concat(parts));
}
"""


def decode_bytes(raw: bytes):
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


def _zstd_via_zstandard(raw: bytes):
    try:
        import zstandard as zstd  # type: ignore
    except Exception:
        return None
    try:
        dctx = zstd.ZstdDecompressor()
        stream = dctx.stream_reader(io.BytesIO(raw), read_across_frames=True)
        chunks, total = [], 0
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_INFLATE_BYTES:
                raise RuntimeError("解压后超过 %d MB，请先手工解压再扫描"
                                   % (MAX_INFLATE_BYTES // (1 << 20)))
            chunks.append(chunk)
        return b"".join(chunks)
    except Exception:
        try:
            return dctx.decompress(raw, max_output_size=MAX_INFLATE_BYTES)
        except Exception:
            return None


def _decompressor_paths(program: str):
    """Resolve decompressor binaries from absolute PATH entries outside the working directory."""
    names = (program + ".exe",) if os.name == "nt" else (program, program + ".exe")
    current_directory = Path(os.path.realpath(os.curdir))
    directories = []
    for entry in os.get_exec_path():
        directory = Path(entry)
        if directory.is_absolute() and Path(os.path.realpath(directory)) != current_directory:
            directories.append(directory)
    for name in names:
        for directory in directories:
            candidate = directory / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                yield str(candidate)
                break


def _zstd_via_node(raw: bytes):
    node = next(_decompressor_paths("node"), None)
    if not node:
        return None
    try:
        proc = subprocess.run(
            [node, "-e", NODE_ZSTD_SCRIPT],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180,
        )
    except Exception:
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def _zstd_via_cli(raw: bytes):
    for exe in _decompressor_paths("zstd"):
        try:
            proc = subprocess.run([exe, "-d", "-c"], input=raw,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
        except (OSError, subprocess.SubprocessError):
            proc = None
        if proc is not None and proc.returncode == 0 and proc.stdout:
            return proc.stdout
    seven = next(_decompressor_paths("7z"), None)
    if seven:
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".zst")
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            proc = subprocess.run([seven, "e", "-so", tmp], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=180)
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout
        except Exception:
            return None
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    return None


def decompress_zstd(raw: bytes):
    """Decode multi-frame zstd bytes. Returns (bytes, decoder_name)."""
    if not raw.startswith(ZSTD_MAGIC):
        if len(raw) > MAX_INFLATE_BYTES:
            raise RuntimeError("文件 %d MB，超过单次读取上限 %d MB"
                               % (len(raw) // (1 << 20), MAX_INFLATE_BYTES // (1 << 20)))
        return raw, "plain"
    # node/CLI 回退路径无法流式输出，只能整体缓冲：压缩包本身过大就先拒绝，
    # 免得解压到一半把内存撑爆（zstandard 路径有 max_output_size 兜底）。
    if len(raw) > MAX_INFLATE_BYTES // 2:
        raise RuntimeError("压缩包 %d MB，解压后很可能超过上限，请先手工解压"
                           % (len(raw) // (1 << 20)))
    for name, fn in (("zstandard", _zstd_via_zstandard),
                     ("node:zlib", _zstd_via_node),
                     ("zstd-cli", _zstd_via_cli)):
        out = fn(raw)
        if out:
            # node/CLI 只能整体缓冲：解压结果同样要卡上限，否则压缩炸弹会撑爆内存。
            if len(out) > MAX_INFLATE_BYTES:
                raise RuntimeError("解压后超过 %d MB，请先手工解压再扫描"
                                   % (MAX_INFLATE_BYTES // (1 << 20)))
            return out, name
    raise RuntimeError(ZSTD_HELP)


def _detect_encoding(path: Path) -> str:
    with open(path, "rb") as fh:
        head = fh.read(HEAD_BYTES)
    if not head:
        return "utf-8"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16"
    try:
        head.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        # a multi-byte character may straddle the peek boundary
        try:
            head[:-4].decode("utf-8")
            return "utf-8"
        except UnicodeDecodeError:
            return "gb18030"


@contextmanager
def open_text(src: str):
    """Yield (text_stream, meta) for a path, '-' (stdin) or a directory entry."""
    if src == "-":
        stream = getattr(sys.stdin, "buffer", None)
        if stream is not None:
            raw = stream.read()
        else:  # 被程序化调用时（如测试里替换成 StringIO），降级成文本读取
            raw = sys.stdin.read().encode("utf-8", "replace")
        text, enc = decode_bytes(raw)
        yield io.StringIO(text), {"source": "<stdin>", "mode": "stdin", "decoder": enc}
        return

    path = Path(src)
    if not path.exists():
        raise FileNotFoundError(str(path))

    if path.suffix.lower() in (".gz", ".gzip"):
        with gzip.open(path, "rb") as fh:
            raw = fh.read(MAX_INFLATE_BYTES + 1)
        if len(raw) > MAX_INFLATE_BYTES:
            raise RuntimeError("解压后超过 %d MB，请先手工解压再扫描"
                               % (MAX_INFLATE_BYTES // (1 << 20)))
        text, enc = decode_bytes(raw)
        yield io.StringIO(text), {"source": str(path), "mode": "gzip", "decoder": enc}
        return

    with open(path, "rb") as fh:
        head = fh.read(8)
    if path.suffix.lower() in (".zst", ".zstd") or head.startswith(ZSTD_MAGIC):
        raw = path.read_bytes()
        data, decoder = decompress_zstd(raw)
        if len(data) > MAX_INFLATE_BYTES:
            raise RuntimeError("解压后超过 %d MB，请先手工解压再扫描" % (MAX_INFLATE_BYTES // (1 << 20)))
        text, enc = decode_bytes(data)
        yield io.StringIO(text), {
            "source": str(path), "mode": "zstd", "decoder": "%s/%s" % (decoder, enc),
        }
        return

    enc = _detect_encoding(path)
    with open(path, "r", encoding=enc, errors="replace", newline="") as fh:
        yield fh, {"source": str(path), "mode": "plain", "decoder": enc}
