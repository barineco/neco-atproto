# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib


KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate", "dyn",
    "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
    "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
    "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while",
}

FORMAT_MACROS = {"format", "write", "writeln"}

METHOD_KINDS = {
    "ok": ("empty", "dot_ok"),
    "err": ("empty", "dot_err"),
    "is_err": ("empty", "is_err"),
    "flatten": ("empty", "flatten"),
    "unwrap_or": ("any", "unwrap_or"),
    "unwrap_or_else": ("any", "unwrap_or_else"),
    "unwrap_or_default": ("empty", "unwrap_or_default"),
    "map_or": ("any", "map_or"),
    "map_or_else": ("any", "map_or_else"),
    "filter_map": ("any", "filter_map"),
}


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start: int
    end: int
    line: int


@dataclass
class Scope:
    kind: str
    fn_name: str | None
    cfg_notes: tuple[str, ...]
    skip: bool


def lex_source(src: str) -> tuple[str, str, dict[int, str], list[Token]]:
    n = len(src)
    no_comments = list(src)
    cleaned = list(src)
    string_literals: dict[int, str] = {}
    i = 0

    def is_ident_char(ch: str) -> bool:
        return ch.isalnum() or ch == "_"

    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                no_comments[i] = " "
                cleaned[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            no_comments[i] = " "
            cleaned[i] = " "
            no_comments[i + 1] = " "
            cleaned[i + 1] = " "
            i += 2
            depth = 1
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    no_comments[i] = " "
                    cleaned[i] = " "
                    no_comments[i + 1] = " "
                    cleaned[i + 1] = " "
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    no_comments[i] = " "
                    cleaned[i] = " "
                    no_comments[i + 1] = " "
                    cleaned[i + 1] = " "
                    depth -= 1
                    i += 2
                else:
                    if src[i] != "\n":
                        no_comments[i] = " "
                        cleaned[i] = " "
                    i += 1
            continue

        raw_match = None
        if ch in ("r", "b", "c") and (i == 0 or not is_ident_char(src[i - 1])):
            m = re.match(r'(?:[bc]?r)(#*)(")', src[i:])
            if m:
                raw_match = m
        if raw_match is not None:
            hashes = raw_match.group(1)
            prefix_len = raw_match.start(2)
            start = i
            j = i + prefix_len + 1
            close_pat = '"' + hashes
            end_pos = src.find(close_pat, j)
            if end_pos == -1:
                end_pos = n
            else:
                end_pos += len(close_pat)
            string_literals[start] = src[i + prefix_len + 1 : max(i + prefix_len + 1, end_pos - len(close_pat))]
            for k in range(start, end_pos):
                if cleaned[k] != "\n":
                    cleaned[k] = " "
            i = end_pos
            continue

        if ch == '"' or (ch in ("b", "c") and i + 1 < n and src[i + 1] == '"' and (i == 0 or not is_ident_char(src[i - 1]))):
            start = i
            quote_pos = i if ch == '"' else i + 1
            j = quote_pos + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            string_literals[start] = src[quote_pos + 1 : max(quote_pos + 1, j - 1)]
            for k in range(start, min(j, n)):
                if cleaned[k] != "\n":
                    cleaned[k] = " "
            i = j
            continue

        if ch == "'" or (ch == "b" and i + 1 < n and src[i + 1] == "'" and (i == 0 or not is_ident_char(src[i - 1]))):
            quote_pos = i if ch == "'" else i + 1
            if quote_pos + 1 < n:
                nxt = src[quote_pos + 1]
                if nxt == "\\":
                    j = quote_pos + 2
                    while j < n and src[j] != "\n":
                        if src[j] == "\\":
                            j += 2
                            continue
                        if src[j] == "'":
                            j += 1
                            break
                        j += 1
                    for k in range(i, min(j, n)):
                        if cleaned[k] != "\n":
                            cleaned[k] = " "
                    i = j
                    continue
                if nxt != "'" and quote_pos + 2 < n and src[quote_pos + 2] == "'":
                    for k in range(i, quote_pos + 3):
                        if cleaned[k] != "\n":
                            cleaned[k] = " "
                    i = quote_pos + 3
                    continue

        i += 1

    cleaned_str = "".join(cleaned)
    no_comments_str = "".join(no_comments)

    tokens: list[Token] = []
    line = 1
    pos = 0
    length = len(cleaned_str)
    while pos < length:
        c = cleaned_str[pos]
        if c == "\n":
            line += 1
            pos += 1
            continue
        if c.isspace():
            pos += 1
            continue
        if c.isalpha() or c == "_":
            end = pos + 1
            while end < length and (cleaned_str[end].isalnum() or cleaned_str[end] == "_"):
                end += 1
            tokens.append(Token("IDENT", cleaned_str[pos:end], pos, end, line))
            pos = end
            continue
        if c.isdigit():
            end = pos + 1
            while end < length and (cleaned_str[end].isalnum() or cleaned_str[end] == "_"):
                end += 1
            tokens.append(Token("NUM", cleaned_str[pos:end], pos, end, line))
            pos = end
            continue
        if pos + 1 < length and cleaned_str[pos : pos + 2] in ("::", "=>", "->", "..", "&&", "||", "==", "!=", "<=", ">="):
            tokens.append(Token("PUNCT", cleaned_str[pos : pos + 2], pos, pos + 2, line))
            pos += 2
            continue
        tokens.append(Token("PUNCT", c, pos, pos + 1, line))
        pos += 1

    return no_comments_str, cleaned_str, string_literals, tokens


def parse_cfg_attr(raw_attr: str) -> tuple[bool, str | None]:
    inner = raw_attr.strip()
    if inner.startswith("#![") and inner.endswith("]"):
        inner = inner[3:-1].strip()
    elif inner.startswith("#[") and inner.endswith("]"):
        inner = inner[2:-1].strip()

    if inner == "test" or re.fullmatch(r"(?:core::|std::)?(?:prelude::(?:v\d+::)?)?test", inner):
        return True, None

    if not inner.startswith("cfg"):
        return False, None
    rest = inner[3:].lstrip()
    if not (rest.startswith("(") and rest.endswith(")")):
        return False, None
    arg = rest[1:-1].strip()

    is_cfg_test = False
    if arg == "test":
        is_cfg_test = True
    elif arg.startswith("all(") and arg.endswith(")"):
        parts = [p.strip() for p in arg[4:-1].split(",")]
        if "test" in parts:
            is_cfg_test = True

    feature_note = inner if re.search(r"\bfeature\b", arg) else None
    return is_cfg_test, feature_note


def find_matching(tokens: list[Token], idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for j in range(idx, len(tokens)):
        if tokens[j].text == open_ch:
            depth += 1
        elif tokens[j].text == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


def extract_closure(tokens: list[Token], paren_idx: int, end_paren: int) -> tuple[list[str], int, int] | None:
    p = paren_idx + 1
    if p < end_paren and tokens[p].text == "move":
        p += 1
    if p >= end_paren:
        return None
    if tokens[p].text == "||":
        return [], p + 1, end_paren
    if tokens[p].text != "|":
        return None
    q = p + 1
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    while q < end_paren:
        t = tokens[q].text
        if t == "<":
            angle_depth += 1
        elif t == ">" and angle_depth > 0:
            angle_depth -= 1
        elif t == "(":
            paren_depth += 1
        elif t == ")" and paren_depth > 0:
            paren_depth -= 1
        elif t == "[":
            bracket_depth += 1
        elif t == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif t == "|" and angle_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            break
        q += 1
    if q >= end_paren:
        return None

    params: list[str] = []
    cur = p + 1
    while cur < q:
        while cur < q and tokens[cur].text in ("&", "mut", "ref"):
            cur += 1
        if cur < q and tokens[cur].kind == "IDENT":
            params.append(tokens[cur].text)
        while cur < q and tokens[cur].text != ",":
            if tokens[cur].text == "(":
                cur = find_matching(tokens, cur, "(", ")") + 1
            elif tokens[cur].text == "[":
                cur = find_matching(tokens, cur, "[", "]") + 1
            else:
                cur += 1
        cur += 1
    return params, q + 1, end_paren


def check_stringification(
    var_name: str,
    tokens: list[Token],
    body_start: int,
    body_end: int,
    string_literals: dict[int, str],
) -> list[int]:
    if not var_name or var_name == "_":
        return []
    hits: list[int] = []
    pat = re.compile(r"\{" + re.escape(var_name) + r"(?:[}:.?]|$)")
    j = body_start
    while j < body_end:
        t = tokens[j]
        if (
            t.kind == "IDENT"
            and t.text == var_name
            and j + 3 < body_end
            and tokens[j + 1].text == "."
            and tokens[j + 2].text == "to_string"
            and tokens[j + 3].text == "("
        ):
            hits.append(t.line)
        elif (
            t.kind == "IDENT"
            and t.text in FORMAT_MACROS
            and j + 2 < body_end
            and tokens[j + 1].text == "!"
            and tokens[j + 2].text in ("(", "[", "{")
        ):
            open_ch = tokens[j + 2].text
            close_ch = { "(": ")", "[": "]", "{": "}" }[open_ch]
            macro_end = find_matching(tokens, j + 2, open_ch, close_ch)
            span_start = tokens[j + 2].start
            span_end = tokens[min(macro_end, body_end - 1)].end
            matched = False
            for s_pos, s_val in string_literals.items():
                if span_start <= s_pos < span_end:
                    normalized = s_val.replace("{{", "")
                    if pat.search(normalized):
                        matched = True
                        break
            if matched or any(
                tokens[k].kind == "IDENT" and tokens[k].text == var_name
                for k in range(j + 2, min(macro_end, body_end))
            ):
                hits.append(t.line)
        j += 1
    return hits


def scan_file(
    rel_path: str,
    src: str,
) -> tuple[list[tuple[str, str, str, int, str]], list[str]]:
    no_comments, cleaned, string_literals, tokens = lex_source(src)
    candidates: list[tuple[str, str, str, int, str]] = []
    external_test_mods: list[str] = []

    stack: list[Scope] = [Scope("root", None, (), False)]
    pending_test = False
    pending_features: list[str] = []
    stmt_skip_depth: int | None = None

    token_scopes: list[Scope] = []
    n = len(tokens)
    i = 0

    while i < n:
        tok = tokens[i]

        if stmt_skip_depth is not None:
            token_scopes.append(Scope("test_skip", stack[-1].fn_name, stack[-1].cfg_notes, True))
            if tok.text == "{":
                stack.append(Scope("block", stack[-1].fn_name, stack[-1].cfg_notes, True))
            elif tok.text == "}":
                if len(stack) > 1:
                    stack.pop()
                if len(stack) == stmt_skip_depth:
                    pass
            elif tok.text == ";" and len(stack) == stmt_skip_depth:
                stmt_skip_depth = None
            i += 1
            continue

        if tok.text == "#" and i + 1 < n and tokens[i + 1].text in ("[", "!"):
            bracket_idx = i + 1 if tokens[i + 1].text == "[" else (i + 2 if i + 2 < n and tokens[i + 2].text == "[" else -1)
            if bracket_idx != -1:
                close_idx = find_matching(tokens, bracket_idx, "[", "]")
                raw_attr = no_comments[tok.start : tokens[close_idx].end]
                is_test, feat = parse_cfg_attr(raw_attr)
                if is_test:
                    pending_test = True
                if feat is not None:
                    pending_features.append(feat)
                for _ in range(i, close_idx + 1):
                    token_scopes.append(stack[-1])
                i = close_idx + 1
                continue

        if (pending_test or pending_features) and tok.kind == "IDENT" and tok.text == "mod":
            if i + 2 < n and tokens[i + 1].kind == "IDENT" and tokens[i + 2].text == ";":
                if pending_test and not stack[-1].skip:
                    external_test_mods.append(tokens[i + 1].text)
                pending_test = False
                pending_features.clear()
                for _ in range(3):
                    token_scopes.append(stack[-1])
                i += 3
                continue

        if pending_test and tok.kind == "IDENT" and tok.text in ("let", "return", "if", "while", "for", "loop", "match"):
            stmt_skip_depth = len(stack)
            pending_test = False
            pending_features.clear()
            token_scopes.append(Scope("test_skip", stack[-1].fn_name, stack[-1].cfg_notes, True))
            i += 1
            continue

        if tok.text == "{":
            fn_name = stack[-1].fn_name
            cfg_notes = stack[-1].cfg_notes + tuple(pending_features)
            skip = stack[-1].skip or pending_test
            kind = "block"

            k = i - 1
            paren_d = 0
            angle_d = 0
            bracket_d = 0
            header_tokens: list[Token] = []
            while k >= 0:
                t = tokens[k].text
                if t == ")":
                    paren_d += 1
                elif t == "(":
                    if paren_d == 0:
                        break
                    paren_d -= 1
                elif t == "]":
                    bracket_d += 1
                elif t == "[":
                    if bracket_d == 0:
                        break
                    bracket_d -= 1
                elif t == ">":
                    angle_d += 1
                elif t == "<":
                    if angle_d > 0:
                        angle_d -= 1
                elif paren_d == 0 and bracket_d == 0 and t in (";", "{", "}"):
                    break
                if paren_d == 0 and bracket_d == 0:
                    header_tokens.append(tokens[k])
                k -= 1
            header_tokens.reverse()
            for idx_h, ht in enumerate(header_tokens):
                if ht.kind == "IDENT" and ht.text == "fn" and idx_h + 1 < len(header_tokens) and header_tokens[idx_h + 1].kind == "IDENT":
                    if idx_h + 1 < len(header_tokens) and header_tokens[idx_h + 1].text not in KEYWORDS:
                        fn_name = header_tokens[idx_h + 1].text
                        kind = "fn"
                        break
                if ht.kind == "IDENT" and ht.text == "mod":
                    kind = "mod"

            token_scopes.append(stack[-1])
            stack.append(Scope(kind, fn_name, cfg_notes, skip))
            pending_test = False
            pending_features.clear()
            i += 1
            continue

        if tok.text == "}":
            if len(stack) > 1:
                stack.pop()
            token_scopes.append(stack[-1])
            i += 1
            continue

        if tok.text == ";":
            pending_test = False
            pending_features.clear()

        token_scopes.append(stack[-1])
        i += 1

    idx = 0
    while idx < n:
        sc = token_scopes[idx]
        if sc.skip or sc.fn_name is None:
            idx += 1
            continue

        tok = tokens[idx]
        fn_name = sc.fn_name
        note = ", ".join(dict.fromkeys(sc.cfg_notes))

        if tok.text == "." and idx + 2 < n and tokens[idx + 1].kind == "IDENT" and tokens[idx + 2].text == "(":
            m_name = tokens[idx + 1].text
            m_line = tokens[idx + 1].line
            paren_idx = idx + 2
            end_paren = find_matching(tokens, paren_idx, "(", ")")

            if m_name in METHOD_KINDS:
                arity_req, kind_label = METHOD_KINDS[m_name]
                if arity_req == "empty":
                    if end_paren == paren_idx + 1:
                        candidates.append((rel_path, fn_name, kind_label, m_line, note))
                else:
                    candidates.append((rel_path, fn_name, kind_label, m_line, note))
            elif m_name in ("map_err", "or_else"):
                cl = extract_closure(tokens, paren_idx, end_paren)
                if cl is not None:
                    params, body_start, body_end = cl
                    if params:
                        arg = params[0]
                        str_hits = check_stringification(arg, tokens, body_start, body_end, string_literals)
                        if str_hits:
                            for hit_line in str_hits:
                                candidates.append((rel_path, fn_name, "error_to_string", hit_line, note))
                        else:
                            used = arg != "_" and any(
                                tokens[k].kind == "IDENT" and tokens[k].text == arg
                                for k in range(body_start, body_end)
                            )
                            if arg == "_" or not used:
                                kind_label = "map_err_unused_arg" if m_name == "map_err" else "or_else_ignore"
                                candidates.append((rel_path, fn_name, kind_label, m_line, note))

        elif tok.kind == "IDENT" and tok.text == "Err" and idx + 1 < n and tokens[idx + 1].text == "(":
            end_paren = find_matching(tokens, idx + 1, "(", ")")
            inner = tokens[idx + 2 : end_paren]
            if len(inner) == 1 and inner[0].text in ("_", ".."):
                candidates.append((rel_path, fn_name, "err_wildcard", tok.line, note))
            elif len(inner) == 1 and inner[0].kind == "IDENT" and inner[0].text != "_":
                err_var = inner[0].text
                if end_paren + 1 < n and tokens[end_paren + 1].text == "=>":
                    arm_start = end_paren + 2
                    if arm_start < n and tokens[arm_start].text == "{":
                        arm_end = find_matching(tokens, arm_start, "{", "}") + 1
                    else:
                        arm_end = arm_start
                        depth_p = depth_b = depth_c = 0
                        while arm_end < n:
                            t = tokens[arm_end].text
                            if t == "(":
                                depth_p += 1
                            elif t == ")":
                                if depth_p == 0:
                                    break
                                depth_p -= 1
                            elif t == "[":
                                depth_b += 1
                            elif t == "]":
                                if depth_b == 0:
                                    break
                                depth_b -= 1
                            elif t == "{":
                                depth_c += 1
                            elif t == "}":
                                if depth_c == 0:
                                    break
                                depth_c -= 1
                            elif t == "," and depth_p == 0 and depth_b == 0 and depth_c == 0:
                                break
                            arm_end += 1
                    for hit_line in check_stringification(err_var, tokens, arm_start, arm_end, string_literals):
                        candidates.append((rel_path, fn_name, "error_to_string", hit_line, note))
                elif idx >= 2 and tokens[idx - 1].text == "let" and tokens[idx - 2].text in ("if", "while"):
                    scan = end_paren + 1
                    dp = db = 0
                    while scan < n:
                        t = tokens[scan].text
                        if t == "(":
                            dp += 1
                        elif t == ")":
                            dp = max(0, dp - 1)
                        elif t == "[":
                            db += 1
                        elif t == "]":
                            db = max(0, db - 1)
                        elif t == "{" and dp == 0 and db == 0:
                            blk_end = find_matching(tokens, scan, "{", "}") + 1
                            for hit_line in check_stringification(err_var, tokens, scan, blk_end, string_literals):
                                candidates.append((rel_path, fn_name, "error_to_string", hit_line, note))
                            break
                        elif t == ";" and dp == 0 and db == 0:
                            break
                        scan += 1

        elif tok.kind == "IDENT" and tok.text == "let" and idx + 2 < n and tokens[idx + 1].text == "_":
            k = idx + 2
            dp = db = dc = 0
            found_eq = False
            while k < n:
                t = tokens[k].text
                if t == "(":
                    dp += 1
                elif t == ")":
                    dp -= 1
                elif t == "[":
                    db += 1
                elif t == "]":
                    db -= 1
                elif t == "{":
                    dc += 1
                elif t == "}":
                    dc -= 1
                elif t == "=" and dp == 0 and db == 0 and dc == 0:
                    found_eq = True
                    break
                elif t == ";" and dp == 0 and db == 0 and dc == 0:
                    break
                k += 1
            if found_eq:
                candidates.append((rel_path, fn_name, "let_discard", tok.line, note))

        elif (
            tok.kind == "IDENT"
            and tok.text in ("if", "while")
            and idx + 3 < n
            and tokens[idx + 1].text == "let"
            and tokens[idx + 2].text == "Ok"
            and tokens[idx + 3].text == "("
        ):
            kind_label = "if_let_ok" if tok.text == "if" else "while_let_ok"
            candidates.append((rel_path, fn_name, kind_label, tok.line, note))

        elif (
            tok.kind == "IDENT"
            and tok.text == "process"
            and idx + 3 < n
            and tokens[idx + 1].text == "::"
            and tokens[idx + 2].text == "exit"
            and tokens[idx + 3].text == "("
        ):
            candidates.append((rel_path, fn_name, "process_exit", tok.line, note))

        elif tok.text == "[" and idx > 0 and idx + 2 < n and tokens[idx + 1].text == "&":
            prev = tokens[idx - 1]
            is_expr_prev = (
                (prev.kind == "IDENT" and prev.text not in KEYWORDS)
                or prev.text in (")", "]")
            )
            if is_expr_prev:
                end_br = find_matching(tokens, idx, "[", "]")
                inner = tokens[idx + 1 : end_br]
                has_comma = False
                dp = db = dc = 0
                for it in inner:
                    if it.text == "(":
                        dp += 1
                    elif it.text == ")":
                        dp -= 1
                    elif it.text == "[":
                        db += 1
                    elif it.text == "]":
                        db -= 1
                    elif it.text == "{":
                        dc += 1
                    elif it.text == "}":
                        dc -= 1
                    elif it.text == "," and dp == 0 and db == 0 and dc == 0:
                        has_comma = True
                        break
                after_amp = inner[1].text if len(inner) > 1 else ""
                if not has_comma and after_amp not in ("mut", "'", "str"):
                    candidates.append((rel_path, fn_name, "map_index", tok.line, note))

        idx += 1

    return candidates, external_test_mods


def collect_workspace_files(root: Path) -> list[Path]:
    cargo_toml = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    members = cargo_toml.get("workspace", {}).get("members", [])
    files: list[Path] = []
    for member in members:
        src_dir = root / member / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel_parts = rs_file.relative_to(root / member).parts
            if any(part in ("tests", "examples", "benches") for part in rel_parts):
                continue
            if rs_file.name == "build.rs":
                continue
            files.append(rs_file)
    return files


def scan_workspace(root: Path) -> list[tuple[str, str, str, int, str]]:
    files = collect_workspace_files(root)
    excluded_paths: set[Path] = set()
    file_results: list[tuple[Path, list[tuple[str, str, str, int, str]]]] = []

    for rs_file in files:
        rel_path = rs_file.relative_to(root).as_posix()
        src = rs_file.read_text(encoding="utf-8")
        cands, ext_mods = scan_file(rel_path, src)
        for mod_name in ext_mods:
            parent_dir = rs_file.parent
            if rs_file.stem not in ("lib", "main", "mod"):
                mod_dir = parent_dir / rs_file.stem
            else:
                mod_dir = parent_dir
            excluded_paths.add((mod_dir / f"{mod_name}.rs").resolve())
            excluded_dir = (mod_dir / mod_name).resolve()
            for candidate_file in files:
                try:
                    candidate_file.resolve().relative_to(excluded_dir)
                    excluded_paths.add(candidate_file.resolve())
                except ValueError:
                    pass
        file_results.append((rs_file, cands))

    all_candidates: list[tuple[str, str, str, int, str]] = []
    for rs_file, cands in file_results:
        if rs_file.resolve() in excluded_paths:
            continue
        all_candidates.extend(cands)
    return all_candidates


def check_bin_main_exit(root: Path) -> list[tuple[str, int]]:
    proc = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    meta = json.loads(proc.stdout)
    workspace_members = set(meta.get("workspace_members", []))
    hits: list[tuple[str, int]] = []
    seen_paths: set[Path] = set()

    for pkg in meta.get("packages", []):
        if pkg.get("id") not in workspace_members:
            continue
        for target in pkg.get("targets", []):
            if "bin" not in target.get("kind", []):
                continue
            src_path = Path(target["src_path"]).resolve()
            if src_path in seen_paths or not src_path.is_file():
                continue
            seen_paths.add(src_path)
            rel_path = src_path.relative_to(root.resolve()).as_posix()
            cands, _ = scan_file(rel_path, src_path.read_text(encoding="utf-8"))
            for _, fn_name, kind, line, _ in cands:
                if fn_name == "main" and kind == "process_exit":
                    hits.append((rel_path, line))
    return hits


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", action="store_true")
    parser.add_argument("--bin-main-exit", action="store_true")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent

    if args.bin_main_exit:
        hits = check_bin_main_exit(root)
        for path, line in hits:
            print(f"{path}:{line}: process::exit in main")
        return 1 if hits else 0

    candidates = scan_workspace(root)
    if args.count:
        print(len(candidates))
        return 0

    print("file\tfunction\tkind\tline\tnote")
    for rel_path, fn_name, kind, line, note in candidates:
        print(f"{rel_path}\t{fn_name}\t{kind}\t{line}\t{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
