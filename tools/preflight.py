#!/usr/bin/env python3
"""preflight —— 一次跑完 CI 会跑的所有门禁。

存在的理由：v0.5.7 到 v0.5.11 的每一轮我都在本地跑 `unittest` 然后说"全绿"，
而 CI 从第一轮起就是红的——因为 lint 只在 3.12 的 job 上跑，我从没在本地跑过
ruff。这个脚本把 CI 的每一步搬到本地，缺一样就算失败，不许再用"测试通过"
冒充"可以发布"。

    python -B tools/preflight.py            # 全部门禁
    python -B tools/preflight.py --quick    # 跳过多版本，只跑当前解释器
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(ROOT, "skills", "dsh-agent-behavior-analyst", "scripts", "dsh_log_scan.py")
SAMPLE = os.path.join(ROOT, "skills", "dsh-agent-behavior-analyst", "examples", "sample_session.v4.jsonl")
VERIFY_CLAIMS = os.path.join(ROOT, "tools", "verify_claims.py")
RUFF_VERSION = "0.17.6"

_SYNTAX_CHECK_SNIPPET = (
    "import pathlib, sys; "
    "root = pathlib.Path(sys.argv[1]); "
    "[compile(p.read_text(encoding='utf-8'), str(p), 'exec') for p in sorted(root.rglob('*.py'))]"
)


def _env():
    env = dict(os.environ)
    env.pop("PYTHONPYCACHEPREFIX", None)  # 本机该变量指向 sandbox，会把 pyc 写到别处
    return env


def _run(label, cmd, expect_text=None):
    done = subprocess.run(cmd, cwd=ROOT, env=_env(), capture_output=True,
                          encoding="utf-8", errors="replace")
    out = (done.stdout or "") + (done.stderr or "")
    if expect_text and expect_text not in out:
        return label, False, "输出里没有 %r" % expect_text, out
    return label, done.returncode == 0, out, out


def _ruff_cmd():
    if shutil.which("ruff"):
        return ["ruff"]
    candidates = [[sys.executable, "-m", "ruff"]]
    if shutil.which("py"):
        candidates.extend([
            ["py", "-3.14", "-m", "ruff"],
            ["py", "-3", "-m", "ruff"],
        ])
    for cmd in candidates:
        try:
            probe = subprocess.run(cmd + ["--version"], cwd=ROOT,
                                   capture_output=True, encoding="utf-8", errors="replace")
        except OSError:
            continue
        if probe.returncode == 0:
            return cmd
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="run every CI gate locally")
    parser.add_argument("--quick", action="store_true", help="只跑当前解释器，不做多版本矩阵")
    args = parser.parse_args(argv)

    print("解释器: %s" % sys.version.split()[0])
    results = []

    results.append(_run("unit tests", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"]))
    results.append(_run("verify_claims --check-docs", [sys.executable, "-B", VERIFY_CLAIMS, "--check-docs"]))
    # Compile in memory with -B so preflight never writes __pycache__/*.pyc into the repo.
    results.append(_run("syntax check (SyntaxWarning=error)",
                        [sys.executable, "-B", "-W", "error::SyntaxWarning", "-c",
                         _SYNTAX_CHECK_SNIPPET, "skills/dsh-agent-behavior-analyst/scripts"]))
    results.append(_run("syntax check tools",
                        [sys.executable, "-B", "-W", "error::SyntaxWarning", "-c",
                         _SYNTAX_CHECK_SNIPPET, "tools"]))
    results.append(_run("sample --check", [sys.executable, "-B", SCAN, SAMPLE, "--check"]))

    with tempfile.TemporaryDirectory() as tmp:
        sample_md = os.path.join(tmp, "preflight-sample.md")
        results.append(_run("sample md", [sys.executable, "-B", SCAN, SAMPLE, "--format", "md", "--out", sample_md]))
        js = os.path.join(tmp, "sample.json")
        label, ok, out, _ = _run("sample json", [sys.executable, "-B", SCAN, SAMPLE,
                                                 "--format", "json", "--out", js])
        if ok:
            with open(js, encoding="utf-8") as fh:
                data = json.load(fh)
            ok = data.get("schema") == "report/v3"
            out = "schema=%s events=%s" % (data.get("schema"), (data.get("report") or {}).get("counts", {}).get("events"))
        results.append((label, ok, out, out))

    ruff = _ruff_cmd()
    if ruff is None:
        # 故意判失败：本地没有 ruff 时"绿"是假的，CI 会红。
        hint = "当前解释器（%s）未安装 ruff（CI 固定 %s）。请运行：python -m pip install ruff==%s" % (
            sys.executable, RUFF_VERSION, RUFF_VERSION)
        results.append(("ruff check", False, hint, hint))
    else:
        results.append(_run("ruff check", ruff + ["check", ".", "--output-format", "concise"]))

    if not args.quick:
        uv_bin = shutil.which("uv")
        if uv_bin is None:
            hint = "未安装 uv，无法运行多版本矩阵（可用 --quick 跳过）"
            results.append(("py3.9/3.10 matrix", False, hint, hint))
        else:
            for extra in ("3.9", "3.10"):
                try:
                    done = subprocess.run([uv_bin, "run", "--python", extra, "python", "-B", "-m", "unittest",
                                           "discover", "-s", "tests"], cwd=ROOT, env=_env(),
                                          capture_output=True, encoding="utf-8", errors="replace")
                except OSError as exc:
                    results.append(("py%s" % extra, False, "执行 uv 失败：%s" % exc, str(exc)))
                    continue
                out = (done.stdout or "") + (done.stderr or "")
                if done.returncode != 0 and "No such file or directory" in out:
                    results.append(("py%s" % extra, False, "没有 uv 或该解释器未安装", out))
                else:
                    results.append(("py%s" % extra, done.returncode == 0, out, out))

    print()
    failed = []
    for label, ok, brief, full in results:
        tail = ""
        for line in reversed(brief.splitlines()):
            if line.startswith(("Ran ", "OK", "FAILED", "schema=")):
                tail = line.strip()
                break
        print("%-32s %s%s" % (label, "PASS" if ok else "FAIL", ("  " + tail) if tail else ""))
        if not ok:
            failed.append((label, full))

    if failed:
        print()
        for label, full in failed:
            print("===== %s =====" % label)
            print("\n".join(full.splitlines()[-30:]))
        return 1
    print("\n全部门禁通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
