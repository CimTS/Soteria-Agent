"""Select bounded, untrusted evidence from clean source blobs at HEAD."""

import json
import os
import re
import subprocess
from pathlib import Path
from threading import Timer

from .changes import Change, is_excluded

MAX_LISTING = 2 * 1024 * 1024
MAX_SOURCE = 32 * 1024
MAX_FILES = 64
MAX_EXCERPT = 2048
MAX_CONTEXT = 6144
LABEL = "\n\nUntrusted repository context\n"
SOURCE = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".java",
    ".rs",
    ".rb",
    ".php",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".cs",
    ".kt",
    ".swift",
}
SENSITIVE = re.compile(
    r"credential|secret|password|passwd|private|token|api.?key|settings|config|environment|"
    r"(?:^|[._/-])(?:env|keys?|pem|p12|pfx|id_rsa|authinfo|keystore|cert)(?:$|[._/-])",
    re.IGNORECASE,
)
LITERAL = re.compile(
    r"private key|bearer\s+\S+|(?:password|passwd|credential|secret|token|api.?key)\b['\"]?\s*[:=]",
    re.IGNORECASE,
)


def valid_path(name: str) -> bool:
    return (
        name.isprintable()
        and not name.startswith("-")
        and "\\" not in name
        and ":" not in name
        and all(p not in {"", ".", ".."} for p in name.split("/"))
    )


def _git(root: Path, *args: str, data: bytes = b"") -> bytes:
    # Never inherit a different worktree, index, object store, pager or Git config.
    env = {
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_CEILING_DIRECTORIES": str(root.parent),
    }
    cmd = [
        "git",
        "--no-optional-locks",
        "--no-replace-objects",
        "--literal-pathspecs",
        f"--work-tree={root}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        *args,
    ]
    if args[0] == "ls-tree":
        # Bound the listing itself before splitting it into records. Other
        # commands only receive the capped set of paths or verified blob IDs.
        with subprocess.Popen(
            cmd,
            cwd=root,
            env=env,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            timer = Timer(5, proc.kill)
            timer.start()
            try:
                listing = proc.stdout.read(MAX_LISTING + 1)
                if len(listing) > MAX_LISTING:
                    proc.kill()
                    raise ValueError("Repository listing too large")
                if proc.wait():
                    raise ValueError("Cannot list repository")
                return listing
            finally:
                timer.cancel()
    return subprocess.run(
        cmd,
        cwd=root,
        env=env,
        shell=False,
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=5,
    ).stdout


def _sources(root: Path, changes: list[Change]) -> tuple[dict[str, str], bool]:
    """Use fixed HEAD. No user ref, diff filename or model output is a revision."""
    if not (root / ".git").exists():
        raise ValueError("Expected a repository root")
    changed = {c.filename for c in changes}
    candidates = {}
    truncated = False
    for item in _git(root, "ls-tree", "-rzl", "HEAD", "--").split(b"\0"):
        if not item:
            continue
        meta, raw = item.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        if mode not in (b"100644", b"100755") or kind != b"blob":
            continue
        name = raw.decode()
        if (
            not valid_path(name)
            or any(p.startswith(".") for p in name.split("/"))
            or name in changed
            or is_excluded(name)
            or SENSITIVE.search(name)
            or Path(name).suffix.lower() not in SOURCE
        ):
            continue
        if int(size) > MAX_SOURCE or len(raw) > 512:
            truncated = True
            continue
        if len(candidates) == MAX_FILES:
            truncated = True
            break
        candidates[name] = (mode, oid, int(size))
    if not candidates:
        return {}, truncated

    # Only ordinary, tracked, stage-zero entries qualify. Ignore skip-worktree
    # and assume-unchanged entries even if Git omits them from its dirty list.
    index = set(_git(root, "ls-files", "-v", "--stage", "-z", "--", *candidates).split(b"\0"))
    dirty = set(
        _git(
            root,
            "diff-index",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=all",
            "--name-only",
            "-z",
            "HEAD",
            "--",
            *candidates,
        ).split(b"\0")
    )
    clean = [
        (name, oid, size)
        for name, (mode, oid, size) in candidates.items()
        if name.encode() not in dirty
        and b"H " + mode + b" " + oid + b" 0\t" + name.encode() in index
    ]
    contents = _git(
        root, "cat-file", "--batch", "--", data=b"".join(oid + b"\n" for _, oid, _ in clean)
    )
    sources = {}
    offset = 0
    for name, oid, size in clean:
        header = oid + b" blob " + str(size).encode() + b"\n"
        if not contents.startswith(header, offset):
            raise ValueError("Unexpected blob response")
        offset += len(header)
        raw = contents[offset : offset + size]
        offset += size + 1
        try:
            text = raw.decode()
        except UnicodeDecodeError:
            continue
        if not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text) and not LITERAL.search(text):
            sources[name] = text
    return sources, truncated


def load_sources(repo: Path, changes: list[Change]) -> tuple[dict[str, str], bool]:
    if str(repo).startswith("-"):
        raise ValueError("Invalid --repo path")
    if any(not valid_path(c.filename) for c in changes):
        raise ValueError("Invalid diff path for repository context")
    try:
        return _sources(repo.resolve(strict=True), changes)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return {}, True


def excerpts(sources: dict[str, str], batch: list[Change], budget: int) -> tuple[dict, bool]:
    """Match calls and imported modules without resolving paths from the patch."""
    code = "\n".join(c.patch for c in batch)
    names = set(re.findall(r"\b([A-Za-z_]\w{2,})\s*\(", code))
    names -= {"for", "while", "switch", "return", "catch", "function"}
    imports = set(re.findall(r"\b(?:from|import)\s+['\"]?[./]*(\w+)", code))
    limit = min(MAX_CONTEXT, budget - len(LABEL.encode()))
    result = {}
    truncated = False
    for name, text in sources.items():
        line = next((m.start() for m in re.finditer(r"\b(\w+)\s*\(", text) if m[1] in names), None)
        if line is None and Path(name).stem not in imports:
            continue
        # Preserve inputs and imports before a call, especially in small helpers.
        raw = text.encode()
        match_offset = len(text[: line or 0].encode())
        start = max(0, min(match_offset - MAX_EXCERPT // 4, len(raw) - MAX_EXCERPT))
        snippet = raw[start : start + MAX_EXCERPT].decode(errors="ignore")
        truncated |= len(raw) > MAX_EXCERPT
        trial = {**result, name: snippet}
        if len(json.dumps(trial, ensure_ascii=False).encode()) > limit:
            truncated = True
            continue
        result = trial
    return result, truncated
