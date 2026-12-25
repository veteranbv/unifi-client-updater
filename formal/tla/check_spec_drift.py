#!/usr/bin/env python3
# Vendored from veteranbv/agent-proof-kit@21d428f
# (tools/tla/check_spec_drift.py).
"""Check TLA+ specifications for broken source anchors and git commit drift.

Reads optional header annotations inside each .tla file:
    \\* @sync-commit: <git-sha-or-tag>
    \\* @covers: <repo-relative-path>

Also extracts inline path:line anchors from TLA+ comments (for example
``\\* src/lock.py:42`` or ``(* src/lock.py:42 *)``) for any tracked repository
path containing a directory separator, or bare code filenames when unambiguous.
Compares each covered file against git history since the sync commit (or the last
commit that modified the .tla file when @sync-commit is absent, or --pr-base in
PR mode).

Exit codes:
    0  All checked specs are in sync (or only non-strict findings without --strict).
    2  At least one spec is stale, has broken anchors, or fails --strict
       (unanchored, ambiguous basename anchors, or zero specs discovered).
    1  Invalid arguments or git runtime error.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, NoReturn, Optional, Sequence, Set, Tuple

# A comment line that starts with one of these is an annotation. Stars before or
# after it belong to the frame of a block comment.
ANNOTATION_RE = re.compile(r"^[\s\\*]*@(sync-commit|covers):\s*(.*?)[\s*]*$")
URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")

_PATH_SEG = r"(?:[A-Za-z0-9_.-]|\[[A-Za-z0-9_.-]+\]|\[\[[A-Za-z0-9_.-]+\]\])+"
_SLASH_PATH = rf"{_PATH_SEG}(?:/{_PATH_SEG})+"
_CODE_EXT = (
    r"(?:py|sh|ts|tsx|js|jsx|mjs|cjs|yml|yaml|rs|go|rb|c|h|cpp|java|toml|json|sql)"
)

# Inline repo-relative slash path:line or path:start-end (any file extension).
# The end of the token keeps image tags such as library/node:20-alpine out.
INLINE_SLASH_ANCHOR_RE = re.compile(
    rf"(?<![\w./\]-])({_SLASH_PATH}):(\d+)(?:-(\d+))?(?![\w-])"
)
# filename:line or path:line with a recognized code extension. It counts whatever
# follows the number, so that src/app.py:12-ish is still checked.
INLINE_CODE_ANCHOR_RE = re.compile(
    rf"(?<![\w./\]-])({_PATH_SEG}(?:/{_PATH_SEG})*\.{_CODE_EXT}):(\d+)(?:-(\d+))?"
)
# Bare repo-relative slash paths in comments without :line (any extension;
# validated against git ls-files or sync commit history).
COMMENT_PATH_RE = re.compile(rf"(?<![\w./\]-])({_SLASH_PATH})(?!:\d|[\w/\[.\-])")

# A word after the first path of an @covers line that continues the list.
LISTED_PATH_RE = re.compile(rf"{_SLASH_PATH}|{_PATH_SEG}\.\w+")

# Outside a comment: a string, a line comment or the start of a block comment.
SPEC_TOKEN_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|\\\*[^\n]*|\(\*')
# Inside a block comment, which can be nested.
BLOCK_COMMENT_EDGE_RE = re.compile(r"\(\*|\*\)")

GIT_TIMEOUT_SECONDS = 15


class KitArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that normalizes CLI usage errors to exit code 1."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _run_git(repo: Path, args: List[str]) -> Tuple[int, str, str]:
    """Run Git so that personal settings do not change what it prints."""
    options = ["--literal-pathspecs", "-c", "log.showSignature=false"]
    try:
        proc = subprocess.run(
            ["git", *options, "-C", str(repo), *args],
            capture_output=True,
            # A file name on Linux can hold any byte.
            encoding=sys.getfilesystemencoding(),
            errors="surrogateescape",
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("git was not found. Install Git first.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"git {args[0]} took longer than {GIT_TIMEOUT_SECONDS} seconds."
        ) from exc
    return proc.returncode, proc.stdout, proc.stderr


def _git_diff(repo: Path, args: List[str]) -> Tuple[int, str, str]:
    """Compare two commits as Git does, not with the diff tool the user has set up."""
    return _run_git(repo, ["diff", "--no-ext-diff", "--no-textconv", *args])


def _why_not_repo_top(repo: Path) -> Optional[str]:
    """Return None if repo is the top folder of a Git repository, or what is wrong."""
    rc, out, err = _run_git(repo, ["rev-parse", "--show-toplevel"])
    top = out.rstrip("\n")
    if rc != 0 or not top:
        return f"Git cannot use {repo}: {err.strip() or f'exit {rc}'}"
    # samefile, because macOS accepts a path in another letter case.
    if not os.path.samefile(top, repo):
        return f"{repo} is inside the Git repository {top}. Pass --repo {top}"
    return None


def _normalize_rel_posix(path_str: str) -> str:
    cleaned = PurePosixPath(path_str.replace("\\", "/")).as_posix()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _matches_exclude(rel_posix: str, patterns: Sequence[str]) -> bool:
    norm = _normalize_rel_posix(rel_posix)
    for raw_pat in patterns:
        pat = _normalize_rel_posix(raw_pat)
        if not pat:
            continue
        if fnmatch.fnmatch(norm, pat):
            return True
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if pat.startswith("**/") and fnmatch.fnmatch(norm, pat[3:]):
            return True
        if not any(ch in pat for ch in "*?["):
            trimmed = pat.rstrip("/")
            if norm == trimmed or norm.startswith(trimmed + "/"):
                return True
    return False


def _is_safe_rel(rel: str) -> Optional[str]:
    """Return normalized repo-relative POSIX path if free of traversal, else None."""
    if not rel or rel.startswith("/") or "\x00" in rel:
        return None
    candidate = Path(rel)
    if ".." in candidate.parts or not candidate.parts:
        return None
    return _normalize_rel_posix(candidate.as_posix())


def _safe_repo_file(repo: Path, rel: str) -> Optional[Path]:
    """Resolve rel inside repo without crossing symlinks or escaping repo root."""
    norm = _is_safe_rel(rel)
    if norm is None:
        return None
    candidate = Path(norm)
    repo_resolved = repo.resolve()
    full = repo_resolved / candidate
    cur = repo_resolved
    for part in candidate.parts:
        cur = cur / part
        if cur.is_symlink():
            return None
    try:
        full.relative_to(repo_resolved)
    except ValueError:
        return None
    return full if full.is_file() else None


def _build_tracked_index(
    repo: Path,
) -> Tuple[Set[str], Dict[str, List[str]]]:
    """Return (tracked_files_set, basename_to_rel_paths) from git ls-files."""
    rc, out, err = _run_git(repo, ["ls-files", "-z"])
    if rc != 0:
        detail = err.strip() or f"exit code {rc}"
        raise RuntimeError(f"git ls-files failed in {repo}: {detail}")

    tracked: Set[str] = set()
    basename_index: Dict[str, List[str]] = {}
    for raw_rel in out.split("\0"):
        if not raw_rel:
            continue
        rel = _normalize_rel_posix(raw_rel)
        if rel in tracked:
            continue
        tracked.add(rel)
        name = os.path.basename(rel)
        basename_index.setdefault(name, []).append(rel)
    return tracked, basename_index


def _anchor_ref_label(raw_ref: str, start_line: int, end_line: Optional[int]) -> str:
    if end_line is not None:
        return f"{raw_ref}:{start_line}-{end_line}"
    return f"{raw_ref}:{start_line}"


def _is_image_reference(repo: Path, rel: str, tracked: Set[str]) -> bool:
    """True for a name like library/node in library/node:20.

    The last part has no extension, and the first folder is unknown to the repo:
    not on disk, not in the index and not in any commit up to HEAD. A deleted
    folder stays in the history, so its anchors still count.
    """
    norm = _is_safe_rel(rel)
    if norm is None or "/" not in norm or "." in norm.rsplit("/", 1)[1]:
        return False
    top = norm.split("/", 1)[0]
    if (repo / top).exists() or any(f.startswith(top + "/") for f in tracked):
        return False
    rc, out, _ = _run_git(
        repo, ["log", "-1", "--full-history", "--format=%H", "HEAD", "--", top]
    )
    return rc == 0 and not out.strip()


def _scan_spec(text: str) -> Tuple[List[str], List[Tuple[int, str]]]:
    """Return the string literals and the comments of a TLA+ module.

    A comment is (offset of its text, its text). A string in a comment is part of
    the comment, and so is everything after a block comment that never ends.
    """
    strings: List[str] = []
    comments: List[Tuple[int, str]] = []
    depth = pos = opened = 0
    while True:
        pattern = BLOCK_COMMENT_EDGE_RE if depth else SPEC_TOKEN_RE
        match = pattern.search(text, pos)
        if match is None:
            if depth:
                comments.append((opened, text[opened:]))
            return strings, comments
        pos = match.end()
        token = match.group()
        if token == "(*":
            opened = opened if depth else pos
            depth += 1
        elif token == "*)":
            depth -= 1
            if not depth:
                comments.append((opened, text[opened : match.start()]))
        elif token.startswith('"'):
            strings.append(token)
        else:
            comments.append((match.start() + 2, token[2:]))


def _covers_paths(value: str, tracked: Set[str]) -> List[str]:
    """Return the paths of an @covers line.

    The first word and the first word after a comma always count, so a typo is
    reported. Any other word counts if it is a tracked file or looks like a path.
    The first one that does not starts an ordinary comment.
    """
    if not value.strip(" ,"):
        return [""]
    paths: List[str] = []
    for item in value.split(","):
        for index, word in enumerate(item.split()):
            path = re.split("[#:]", word, maxsplit=1)[0]
            if index and path not in tracked and not LISTED_PATH_RE.fullmatch(path):
                return paths
            paths.append(path)
    return paths


def _strings_changed(repo: Path, base: str, rel: str) -> bool:
    """True if a string in the spec differs between base and HEAD."""
    found = []
    for commit in (base, "HEAD"):
        rc, text, _ = _run_git(repo, ["show", f"{commit}:{rel}"])
        found.append(_scan_spec(text)[0] if rc == 0 else [])
    return found[0] != found[1]


def _validate_line_range(
    start_line: int, end_line: Optional[int], total_lines: int
) -> Optional[str]:
    if end_line is not None and end_line < start_line:
        return f"invalid line range {start_line}-{end_line} (end precedes start)"
    if start_line < 1 or start_line > total_lines:
        return f"line {start_line} exceeds file length {total_lines}"
    if end_line is not None and (end_line < 1 or end_line > total_lines):
        return f"end line {end_line} exceeds file length {total_lines}"
    return None


def parse_spec_references(
    spec_path: Path, tracked: Set[str]
) -> Tuple[
    Optional[Tuple[int, str]],
    List[str],
    List[Tuple[int, str, int, Optional[int]]],
    List[str],
]:
    """Return ((sync_line, sync_ref) | None, explicit_covers, inline_anchors, bare_paths)."""
    sync_annotation: Optional[Tuple[int, str]] = None
    covers: List[str] = []
    anchors: List[Tuple[int, str, int, Optional[int]]] = []
    bare_paths: List[str] = []
    text = spec_path.read_text(encoding="utf-8", errors="replace")

    comment_lines = [
        (lineno, line)
        for offset, comment in _scan_spec(text)[1]
        for lineno, line in enumerate(
            comment.split("\n"), text.count("\n", 0, offset) + 1
        )
    ]
    for lineno, comment in comment_lines:
        annotation = ANNOTATION_RE.match(comment)
        if annotation and annotation.group(1) == "covers":
            covers.extend(_covers_paths(annotation.group(2), tracked))
        elif annotation and sync_annotation is None:
            sync_annotation = (lineno, annotation.group(2))
            continue
        sanitized = URL_RE.sub(" ", comment)
        line_anchors: Dict[int, Tuple[str, int, Optional[int]]] = {}
        for pattern in (INLINE_SLASH_ANCHOR_RE, INLINE_CODE_ANCHOR_RE):
            for m_anc in pattern.finditer(sanitized):
                end_str = m_anc.group(3)
                line_anchors[m_anc.start()] = (
                    m_anc.group(1),
                    int(m_anc.group(2)),
                    int(end_str) if end_str is not None else None,
                )
        for _, (raw_ref, start_no, end_no) in sorted(line_anchors.items()):
            anchors.append((lineno, raw_ref, start_no, end_no))
        for m_path in COMMENT_PATH_RE.finditer(sanitized):
            # A path can end a sentence: "Models src/app.py."
            bare_paths.append(m_path.group(1).rstrip("."))
    return sync_annotation, covers, anchors, bare_paths


def _history_ends_at(repo: Path, commit: str) -> bool:
    """True if a shallow clone cut the history off at this commit.

    Git shows every file as added there, whenever it really changed.
    """
    rc, out, _ = _run_git(repo, ["rev-parse", "--git-path", "shallow"])
    shallow = repo / out.strip()
    return (
        rc == 0
        and shallow.is_file()
        and commit in shallow.read_text(encoding="utf-8").split()
    )


def _is_tag(repo: Path, ref: str) -> bool:
    """True if Git reads this name as a tag: v1, tags/v1 or refs/tags/v1."""
    name = "refs/tags/" + re.sub(r"^(refs/)?tags/", "", ref)
    return _run_git(repo, ["show-ref", "--verify", "-q", name])[0] == 0


def _resolve_pr_merge_base(
    repo: Path, pr_base: str
) -> Tuple[Optional[str], Optional[str]]:
    """Validate pr_base and compute its merge-base with HEAD.

    Returns (merge_base_sha, error_message).
    """
    if not pr_base or pr_base.startswith("-") or re.search(r"[\s\x00]", pr_base):
        return None, f"Invalid --pr-base ref: {pr_base!r}"
    rc, out, _ = _run_git(
        repo, ["rev-parse", "--verify", "-q", f"{pr_base}^{{commit}}"]
    )
    pr_base_sha = out.strip()
    if rc != 0 or not re.fullmatch(r"[0-9a-fA-F]{40}", pr_base_sha):
        return None, f"--pr-base commit not found in git history: {pr_base}"
    rc_mb, out_mb, err_mb = _run_git(repo, ["merge-base", pr_base_sha, "HEAD"])
    merge_base = out_mb.strip()
    if rc_mb != 0 or not re.fullmatch(r"[0-9a-fA-F]{40}", merge_base):
        return (
            None,
            f"git merge-base failed between {pr_base_sha[:12]} and HEAD: "
            f"{err_mb.strip() or f'exit {rc_mb}'}",
        )
    return merge_base, None


def check_spec(
    repo: Path,
    spec_path: Path,
    basename_index: Dict[str, List[str]],
    line_count_cache: Dict[str, int],
    pr_base: Optional[str] = None,
    tracked_files: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    repo_resolved = repo.resolve()
    spec_resolved = spec_path.resolve()
    spec_rel: Optional[str] = None
    try:
        spec_rel = _normalize_rel_posix(
            spec_resolved.relative_to(repo_resolved).as_posix()
        )
        spec_label = spec_rel
    except ValueError:
        spec_label = str(spec_resolved)

    repo_problem = _why_not_repo_top(repo_resolved)
    if repo_problem is not None:
        return {"spec": spec_label, "status": "error", "error": repo_problem}
    if not spec_resolved.is_file():
        return {
            "spec": spec_label,
            "status": "error",
            "error": f"Spec file not found: {spec_path}",
        }

    if tracked_files is None:
        try:
            tracked_files, _ = _build_tracked_index(repo_resolved)
        except RuntimeError as exc:
            return {
                "spec": spec_label,
                "status": "error",
                "error": str(exc),
            }

    pr_merge_base: Optional[str] = None
    if pr_base is not None:
        pr_merge_base, pr_base_err = _resolve_pr_merge_base(repo_resolved, pr_base)
        if pr_base_err is not None or pr_merge_base is None:
            return {
                "spec": spec_label,
                "status": "error",
                "error": pr_base_err or f"Invalid --pr-base ref: {pr_base!r}",
            }
        if spec_rel is None:
            return {
                "spec": spec_label,
                "status": "error",
                "error": "--pr-base requires the spec file to reside inside the repository.",
            }

    sync_annotation, explicit_covers, anchors, bare_paths = parse_spec_references(
        spec_resolved, tracked_files
    )
    sync_commit: Optional[str] = None
    sync_source = "explicit"
    if sync_annotation is None:
        if spec_rel is None:
            return {
                "spec": spec_label,
                "status": "error",
                "error": (
                    "External spec outside repository requires an explicit "
                    "@sync-commit annotation."
                ),
            }
        # A merge commit counts as one change, like a squash. The commits of the pull
        # request itself were checked against its base.
        rc, out, err = _run_git(
            repo_resolved,
            ["log", "-n", "1", "--first-parent", "--format=%H", "--", spec_rel],
        )
        if rc != 0:
            return {
                "spec": spec_label,
                "status": "error",
                "error": f"git log failed for {spec_rel}: {err.strip() or f'exit {rc}'}",
            }
        if out.strip():
            sync_commit = out.strip()
            sync_source = "git_last_modified"
        else:
            sync_source = "none"
    else:
        sync_line, raw_sync = sync_annotation
        invalid_reason: Optional[str] = None
        if not raw_sync or raw_sync.startswith("-") or re.search(r"[\s\x00]", raw_sync):
            invalid_reason = "invalid @sync-commit annotation"
        else:
            rc, out, _ = _run_git(
                repo_resolved, ["rev-parse", "--verify", "-q", f"{raw_sync}^{{commit}}"]
            )
            resolved_sha = out.strip()
            if rc != 0 or not re.fullmatch(r"[0-9a-fA-F]{40}", resolved_sha):
                invalid_reason = "explicit @sync-commit not found in git history"
            elif not resolved_sha.startswith(raw_sync.lower()) and not _is_tag(
                repo_resolved, raw_sync
            ):
                invalid_reason = (
                    "@sync-commit must be a commit hash or a tag; a branch or HEAD "
                    "moves along with the code and hides every change"
                )
            else:
                rc_anc, _, _ = _run_git(
                    repo_resolved,
                    ["merge-base", "--is-ancestor", resolved_sha, "HEAD"],
                )
                if rc_anc != 0:
                    invalid_reason = (
                        f"explicit @sync-commit {raw_sync} is not an ancestor of HEAD; "
                        "omit @sync-commit for in-repo specs"
                    )
                else:
                    sync_commit = resolved_sha
        if invalid_reason is not None:
            return {
                "spec": spec_label,
                "status": "broken_anchors",
                "sync_commit": raw_sync or None,
                "sync_commit_source": sync_source,
                "covered_files": sorted(set(explicit_covers)),
                "anchor_count": len(anchors),
                "broken_anchors": [
                    {
                        "spec_line": sync_line,
                        "ref": raw_sync,
                        "reason": invalid_reason,
                    }
                ],
                "ambiguous_anchors": [],
                "stale_commits": [],
                "diff_changed_files": [],
            }

    anchors = [
        a
        for a in anchors
        if not _is_image_reference(repo_resolved, a[1], tracked_files)
    ]
    covered: Set[str] = set()
    broken: List[Dict[str, Any]] = []
    ambiguous: List[Dict[str, Any]] = []

    def _line_count(rel: str, full: Path) -> int:
        if rel not in line_count_cache:
            line_count_cache[rel] = len(
                full.read_text(encoding="utf-8", errors="replace").splitlines()
            )
        return line_count_cache[rel]

    for rel in explicit_covers:
        norm = _is_safe_rel(rel)
        full = _safe_repo_file(repo_resolved, rel) if norm is not None else None
        if norm is None or full is None:
            broken.append(
                {
                    "spec_line": 0,
                    "ref": rel or "@covers:",
                    "reason": "covered file missing or unsafe",
                }
            )
        elif norm not in tracked_files:
            broken.append(
                {
                    "spec_line": 0,
                    "ref": rel,
                    "reason": "covered file is not tracked by git",
                }
            )
        else:
            covered.add(norm)

    seen_bare: Set[Optional[str]] = {_is_safe_rel(rel) for rel in explicit_covers}
    for rel in bare_paths:
        norm = _is_safe_rel(rel)
        if norm is None or norm in seen_bare:
            continue
        seen_bare.add(norm)
        if norm in tracked_files and _safe_repo_file(repo_resolved, norm) is not None:
            covered.add(norm)
        elif sync_commit:
            rc_old, old_type, _ = _run_git(
                repo_resolved, ["cat-file", "-t", f"{sync_commit}:{norm}"]
            )
            # Only a file counts: a comment may name a directory.
            if rc_old == 0 and old_type.strip() == "blob":
                covered.add(norm)
                broken.append(
                    {
                        "spec_line": 0,
                        "ref": norm,
                        "reason": "referenced file deleted or renamed since sync commit",
                    }
                )

    for spec_line, raw_ref, start_line, end_line in anchors:
        ref_label = _anchor_ref_label(raw_ref, start_line, end_line)
        if "/" in raw_ref:
            norm = _is_safe_rel(raw_ref)
            full = _safe_repo_file(repo_resolved, raw_ref) if norm is not None else None
            if norm is None or full is None:
                broken.append(
                    {
                        "spec_line": spec_line,
                        "ref": ref_label,
                        "reason": "file missing or outside repo",
                    }
                )
                continue
            if norm not in tracked_files:
                broken.append(
                    {
                        "spec_line": spec_line,
                        "ref": ref_label,
                        "reason": "file is not tracked by git",
                    }
                )
                continue
            covered.add(norm)
            total_lines = _line_count(norm, full)
            range_err = _validate_line_range(start_line, end_line, total_lines)
            if range_err is not None:
                broken.append(
                    {
                        "spec_line": spec_line,
                        "ref": ref_label,
                        "reason": range_err,
                    }
                )
        else:
            matches = basename_index.get(raw_ref, [])
            if len(matches) == 1:
                rel = matches[0]
                full = _safe_repo_file(repo_resolved, rel)
                if full is None:
                    covered.add(rel)
                    broken.append(
                        {
                            "spec_line": spec_line,
                            "ref": ref_label,
                            "resolved": rel,
                            "reason": "file missing or unsafe",
                        }
                    )
                    continue
                covered.add(rel)
                total_lines = _line_count(rel, full)
                range_err = _validate_line_range(start_line, end_line, total_lines)
                if range_err is not None:
                    broken.append(
                        {
                            "spec_line": spec_line,
                            "ref": ref_label,
                            "resolved": rel,
                            "reason": range_err,
                        }
                    )
            elif len(matches) > 1:
                ambiguous.append(
                    {
                        "spec_line": spec_line,
                        "ref": ref_label,
                        "candidates": sorted(matches)[:5],
                    }
                )
            else:
                broken.append(
                    {
                        "spec_line": spec_line,
                        "ref": ref_label,
                        "reason": "basename does not match any tracked file",
                    }
                )

    stale_commits: List[Dict[str, str]] = []
    diff_changed_files: List[str] = []
    pr_spec_updated: Optional[bool] = None
    if pr_merge_base is not None:
        assert spec_rel is not None
        # Ignore whitespace-only and blank-line-only spec diffs in PR mode, except
        # inside a string, where a space is part of the value.
        rc_spec_diff, _, err_spec_diff = _git_diff(
            repo_resolved,
            [
                "-w",
                "-b",
                "--ignore-blank-lines",
                "--quiet",
                pr_merge_base,
                "HEAD",
                "--",
                spec_rel,
            ],
        )
        if rc_spec_diff not in (0, 1):
            return {
                "spec": spec_label,
                "status": "error",
                "error": (
                    f"git diff failed for spec {spec_rel}: "
                    f"{err_spec_diff.strip() or f'exit {rc_spec_diff}'}"
                ),
            }
        pr_spec_updated = rc_spec_diff == 1 or _strings_changed(
            repo_resolved, pr_merge_base, spec_rel
        )

        if covered:
            sorted_covered = sorted(covered)
            rc_diff, out_diff, err_diff = _git_diff(
                repo_resolved,
                [
                    "-z",
                    "--name-only",
                    pr_merge_base,
                    "HEAD",
                    "--",
                    *sorted_covered,
                ],
            )
            if rc_diff != 0:
                return {
                    "spec": spec_label,
                    "status": "error",
                    "error": (
                        f"git diff failed for PR base {pr_merge_base[:12]}: "
                        f"{err_diff.strip() or f'exit {rc_diff}'}"
                    ),
                }
            changed_covered = [p for p in out_diff.split("\0") if p]
            if changed_covered and not pr_spec_updated:
                diff_changed_files = changed_covered
                rc_log, out_log, err_log = _run_git(
                    repo_resolved,
                    [
                        "log",
                        "--format=%H\t%s",
                        f"{pr_merge_base}..HEAD",
                        "--",
                        *sorted_covered,
                    ],
                )
                if rc_log != 0:
                    return {
                        "spec": spec_label,
                        "status": "error",
                        "error": (
                            f"git log failed for PR base {pr_merge_base[:12]}: "
                            f"{err_log.strip() or f'exit {rc_log}'}"
                        ),
                    }
                for row in out_log.splitlines():
                    if "\t" in row:
                        sha, subject = row.split("\t", 1)
                        stale_commits.append({"sha": sha[:12], "subject": subject})
    elif sync_commit and covered:
        if sync_source == "git_last_modified" and _history_ends_at(
            repo_resolved, sync_commit
        ):
            return {
                "spec": spec_label,
                "status": "error",
                "error": (
                    "This shallow clone does not show when the spec last changed. "
                    "Run 'git fetch --unshallow', or set 'fetch-depth: 0' in "
                    "actions/checkout."
                ),
            }
        sorted_covered = sorted(covered)
        rc, out, _ = _run_git(
            repo_resolved,
            [
                "log",
                "--format=%H\t%s",
                f"{sync_commit}..HEAD",
                "--",
                *sorted_covered,
            ],
        )
        if rc == 0:
            for row in out.splitlines():
                if "\t" in row:
                    sha, subject = row.split("\t", 1)
                    stale_commits.append({"sha": sha[:12], "subject": subject})
        rc_diff, out_diff, _ = _git_diff(
            repo_resolved,
            ["-z", "--name-only", sync_commit, "HEAD", "--", *sorted_covered],
        )
        if rc_diff == 0:
            diff_changed_files = [p for p in out_diff.split("\0") if p]
        if rc != 0 and rc_diff != 0:
            return {
                "spec": spec_label,
                "status": "error",
                "error": f"git log and diff failed for sync commit {sync_commit[:12]}",
            }

    if covered and not sync_commit and not broken:
        broken.append(
            {
                "spec_line": 0,
                "ref": spec_label,
                "reason": "no @sync-commit baseline and spec has no git commit history",
            }
        )

    if broken:
        status = "broken_anchors"
    elif stale_commits or diff_changed_files:
        status = "stale"
    elif ambiguous:
        status = "ambiguous_anchors"
    elif not covered:
        status = "unanchored"
    else:
        status = "in_sync"

    result: Dict[str, Any] = {
        "spec": spec_label,
        "status": status,
        "sync_commit": sync_commit[:12] if sync_commit else None,
        "sync_commit_source": sync_source,
        "covered_files": sorted(covered),
        "anchor_count": len(anchors),
        "broken_anchors": broken,
        "ambiguous_anchors": ambiguous,
        "stale_commits": stale_commits,
        "diff_changed_files": diff_changed_files,
    }
    if pr_merge_base is not None:
        result["pr_base"] = pr_merge_base[:12]
        result["pr_spec_updated"] = bool(pr_spec_updated)
    return result


def discover_specs(
    repo: Path,
    excludes: Sequence[str] = (),
    tracked_files: Optional[Set[str]] = None,
) -> List[Path]:
    """Discover tracked .tla files via git ls-files (excluding untracked files)."""
    resolved_repo = repo.resolve()
    if tracked_files is None:
        tracked_files, _ = _build_tracked_index(resolved_repo)
    found: List[Path] = []
    for rel in sorted(tracked_files):
        if not rel.endswith(".tla"):
            continue
        if _matches_exclude(rel, excludes):
            continue
        full = _safe_repo_file(resolved_repo, rel)
        if full is not None:
            found.append(full)
    return found


def run_drift_check(
    repo: Path,
    specs: Optional[Sequence[Path]] = None,
    strict: bool = False,
    pr_base: Optional[str] = None,
    excludes: Sequence[str] = (),
    helper_modules: Sequence[str] = (),
) -> Tuple[Dict[str, Any], int]:
    """Run drift checks across a repository and return (payload, exit_code)."""
    try:
        return _run_drift_check(repo, specs, strict, pr_base, excludes, helper_modules)
    except RuntimeError as exc:
        return {"status": "error", "error": str(exc)}, 1


def _run_drift_check(
    repo: Path,
    specs: Optional[Sequence[Path]],
    strict: bool,
    pr_base: Optional[str],
    excludes: Sequence[str],
    helper_modules: Sequence[str],
) -> Tuple[Dict[str, Any], int]:
    resolved_repo = repo.resolve()
    if not resolved_repo.is_dir():
        return {"status": "error", "error": f"Repo directory not found: {repo}"}, 1
    repo_problem = _why_not_repo_top(resolved_repo)
    if repo_problem is not None:
        return {"status": "error", "error": repo_problem}, 1
    if pr_base is not None:
        _, pr_base_err = _resolve_pr_merge_base(resolved_repo, pr_base)
        if pr_base_err is not None:
            return {"status": "error", "error": pr_base_err}, 1

    tracked_files, basename_index = _build_tracked_index(resolved_repo)
    target_specs = (
        list(specs)
        if specs
        else discover_specs(
            resolved_repo, excludes=excludes, tracked_files=tracked_files
        )
    )

    helper_set = {_normalize_rel_posix(h) for h in helper_modules if h.strip()}
    line_count_cache: Dict[str, int] = {}
    results = [
        check_spec(
            resolved_repo,
            s
            if s.is_absolute() or (s.is_file() and not (resolved_repo / s).is_file())
            else resolved_repo / s,
            basename_index,
            line_count_cache,
            pr_base=pr_base,
            tracked_files=tracked_files,
        )
        for s in target_specs
    ]
    for row in results:
        if row.get("status") == "unanchored" and row.get("spec") in helper_set:
            row["status"] = "helper"

    counts: Dict[str, int] = {}
    for row in results:
        st = str(row["status"])
        counts[st] = counts.get(st, 0) + 1

    if not results:
        payload: Dict[str, Any] = {
            "status": "no_specs",
            "repo": resolved_repo.name,
            "total_specs": 0,
            "counts": counts,
            "specs": [],
        }
        return payload, (2 if strict else 0)

    has_error = any(r["status"] == "error" for r in results)
    failing: Set[str] = {"stale", "broken_anchors"}
    if strict:
        failing.update({"unanchored", "ambiguous_anchors"})
    has_ambiguous = any(bool(r.get("ambiguous_anchors")) for r in results)
    has_finding = any(r["status"] in failing for r in results) or (
        strict and has_ambiguous
    )

    if has_error:
        overall_status = "error"
        exit_code = 1
    elif has_finding:
        overall_status = "failed"
        exit_code = 2
    else:
        overall_status = "in_sync"
        exit_code = 0

    payload = {
        "status": overall_status,
        "repo": resolved_repo.name,
        "total_specs": len(results),
        "counts": counts,
        "specs": results,
    }
    return payload, exit_code


def _commit_list(shas: Sequence[str]) -> str:
    more = f" and {len(shas) - 5} more" if len(shas) > 5 else ""
    return f"commit{'s' if len(shas) > 1 else ''} {', '.join(shas[:5])}{more}"


def format_text(payload: Dict[str, Any]) -> str:
    if "error" in payload and "specs" not in payload:
        return f"error: {payload['error']}"
    lines = [
        f"repo: {payload.get('repo')} ({payload.get('total_specs', 0)} specs) "
        f"status={payload.get('status')} {payload.get('counts', {})}"
    ]
    for row in payload.get("specs") or []:
        extra = ""
        if row.get("stale_commits"):
            extra += f" stale={len(row['stale_commits'])}"
        if row.get("broken_anchors"):
            extra += f" broken={len(row['broken_anchors'])}"
        if row.get("ambiguous_anchors"):
            extra += f" ambiguous={len(row['ambiguous_anchors'])}"
        if row.get("pr_spec_updated"):
            extra += " pr_spec_updated=true"
        lines.append(f"  [{row['status']}] {row['spec']}{extra}")
        if row.get("error"):
            lines.append(f"    {row['error']}")
        for item in row.get("broken_anchors") or []:
            lines.append(f"    {item['ref']}: {item['reason']}")
        for item in row.get("ambiguous_anchors") or []:
            candidates = " or ".join(item["candidates"])
            lines.append(f"    {item['ref']}: could be {candidates}")
        if row["status"] == "unanchored":
            lines.append("    names no tracked source file; add '\\* @covers: <path>'")
        if row["status"] == "stale":
            changed = ", ".join(row["diff_changed_files"] or row["covered_files"])
            shas = [item["sha"] for item in row["stale_commits"]]
            commits = f" ({_commit_list(shas)})" if shas else ""
            lines.append(f"    {changed} changed after the spec{commits}")
    # print() refuses the bytes of a file name that is not UTF-8.
    return "\n".join(lines).encode("utf-8", "backslashreplace").decode("utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = KitArgumentParser(
        description="Check TLA+ specs for broken source anchors and git commit drift."
    )
    parser.add_argument("--repo", type=Path, required=True, help="Git repository root.")
    parser.add_argument(
        "--spec",
        type=Path,
        action="append",
        default=None,
        help="Specific .tla file to check (repeatable; defaults to all tracked .tla files in repo).",
    )
    parser.add_argument(
        "--exclude",
        type=str,
        action="append",
        default=None,
        help="Repo-relative glob pattern to exclude when discovering specs (repeatable).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            "Fail with exit code 2 on unanchored specs, ambiguous basename anchors, "
            "or zero discovered specs."
        ),
    )
    parser.add_argument(
        "--pr-base",
        type=str,
        default=None,
        help=(
            "PR base git ref or commit SHA. Check staleness against the PR diff "
            "(merge-base..HEAD) and treat specs with non-whitespace PR updates as "
            "in sync provided all anchors pass."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Output format (default: json).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    payload, exit_code = run_drift_check(
        repo=args.repo,
        specs=args.spec,
        strict=args.strict,
        pr_base=args.pr_base,
        excludes=args.exclude or [],
    )
    if "error" in payload and "specs" not in payload:
        if args.format == "json":
            print(json.dumps({"error": payload["error"]}), file=sys.stderr)
        else:
            print(f"error: {payload['error']}", file=sys.stderr)
        return exit_code

    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(format_text(payload))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
