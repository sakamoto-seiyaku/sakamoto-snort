"""Shared shell logical-command lexer for Host gate boundary and inventory checks.

Handles single/double quotes, backslash escapes, line continuations, unquoted `#` comments,
nested `$(...)` / backtick command substitutions, arithmetic `$(( ... ))` / `(( ... ))` contexts,
multi-line `[[ ... ]]` conditional brackets, FD redirections (`2>&1`, `>&`, `<&`, `&>`, `&>>`),
heredocs (`<<DELIM`, `<<-DELIM`, `<<'DELIM'`) vs here-strings (`<<<`), and cross-line `&&`/`||`/`|`.
"""
from __future__ import annotations


def strip_shell_comment(line: str) -> str:
    """Strip an unquoted `# ...` comment from a single shell line."""
    in_s = False
    in_d = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and not in_s:
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1].isspace() or line[i - 1] in ";|&(){}"):
            return line[:i].rstrip()
    return line


def extract_cmd_substitutions(text: str, *, in_heredoc: bool = False) -> list[str]:
    """Extract inner command text of unquoted `$(...)` and backtick substitutions (skipping `$((...))`).

    When `in_heredoc=True` (POSIX unquoted heredoc body), single and double quotes are literal
    characters and do NOT suppress `$(...)` or backtick command substitution.
    """
    out: list[str] = []
    in_s = False
    in_d = False
    esc = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if esc:
            esc = False
            i += 1
            continue
        if ch == "\\" and (in_heredoc or not in_s):
            esc = True
            i += 1
            continue
        if not in_heredoc:
            if ch == "'" and not in_d:
                in_s = not in_s
                i += 1
                continue
            if ch == '"' and not in_s:
                in_d = not in_d
                i += 1
                continue
        # Arithmetic expansion `$(( ... ))`: extract any nested `$(...)` inside it, not arithmetic text itself.
        if (in_heredoc or not in_s) and text.startswith("$((", i):
            depth = 2
            j = i + 3
            while j < n and depth > 0:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0:
                out.extend(extract_cmd_substitutions(text[i + 3 : j - 2], in_heredoc=False))
                i = j
                continue
        if (in_heredoc or not in_s) and ch == "$" and i + 1 < n and text[i + 1] == "(":
            depth = 1
            sub_s = False
            sub_d = False
            j = i + 2
            while j < n and depth > 0:
                c = text[j]
                if c == "\\" and not sub_s and j + 1 < n:
                    j += 2
                    continue
                if c == "'" and not sub_d:
                    sub_s = not sub_s
                elif c == '"' and not sub_s:
                    sub_d = not sub_d
                elif not sub_s and not sub_d:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                out.append(text[i + 2 : j - 1])
                i = j
                continue
        if (in_heredoc or not in_s) and ch == "`":
            j = i + 1
            while j < n and text[j] != "`":
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            if j < n:
                out.append(text[i + 1 : j])
                i = j + 1
                continue
        i += 1
    return out


def iter_shell_logical_commands_with_heredocs_meta(
    text: str,
) -> list[tuple[str, str, list[tuple[str, bool, str, bool]]]]:
    """Split a shell script into `(op_before, chunk, heredocs)` entries with effective-stdin metadata.

    Each heredoc entry is `(delimiter, is_quoted, body_text, is_effective_stdin)` attached to the
    logical command chunk that declared it. `is_effective_stdin` is True iff this heredoc is the
    last FD-0 stdin redirection on that command (so `sh 3<<'EOF' </dev/null` -> False, and
    `sh <<'A' <<'B'` -> A: False, B: True). Arithmetic contexts (`$(( ... ))` and `(( ... ))`) do
    not mistake bit-shift `<<` for a heredoc.
    """
    chunks: list[tuple[str, str, list[tuple[str, bool, str, bool]]]] = []
    chunk_effective_fd0_order: list[int | None] = []
    buf: list[str] = []
    op_before = ""
    in_s = False
    in_d = False
    esc = False
    sub_depth = 0
    arith_depth = 0
    bracket_depth = 0
    redir_seq = 0
    # POSIX left-to-right per-command FD table: fd -> heredoc order id (or None if non-heredoc/closed).
    cur_fd_map: dict[int, int | None] = {}
    # Each pending heredoc: (delim, strip_tabs, is_quoted, chunk_idx_or_None, fd, redir_order)
    pending_heredocs: list[tuple[str, bool, bool, int | None, int, int]] = []
    i = 0
    n = len(text)

    def _preceding_fd(buf_chars: list[str]) -> int:
        k = len(buf_chars) - 1
        digits: list[str] = []
        while k >= 0 and buf_chars[k].isdigit():
            digits.append(buf_chars[k])
            k -= 1
        if digits and (k < 0 or buf_chars[k].isspace() or buf_chars[k] in ";|&(){}"):
            return int("".join(reversed(digits)))
        return 0

    def _flush(next_op: str) -> None:
        nonlocal buf, op_before, cur_fd_map
        part = "".join(buf).strip()
        buf = []
        if part:
            idx = len(chunks)
            chunks.append((op_before, part, []))
            chunk_effective_fd0_order.append(cur_fd_map.get(0))
            cur_fd_map = {}
            for k, (delim, strip_tabs, is_quoted, target_idx, fd, order) in enumerate(pending_heredocs):
                if target_idx is None:
                    pending_heredocs[k] = (delim, strip_tabs, is_quoted, idx, fd, order)
            op_before = next_op
        elif next_op:
            op_before = next_op

    def _consume_heredocs(pos: int) -> int:
        nonlocal pending_heredocs
        for delim, strip_tabs, is_quoted, target_idx, _fd, order in pending_heredocs:
            body_lines: list[str] = []
            while pos < n:
                nl = text.find("\n", pos)
                if nl < 0:
                    line = text[pos:]
                    pos = n
                else:
                    line = text[pos:nl]
                    pos = nl + 1
                cand = line.lstrip("\t") if strip_tabs else line
                if cand == delim:
                    break
                body_lines.append(cand if strip_tabs else line)
            body = "\n".join(body_lines)
            if target_idx is not None and 0 <= target_idx < len(chunks):
                is_eff_stdin = (chunk_effective_fd0_order[target_idx] == order)
                chunks[target_idx][2].append((delim, is_quoted, body, is_eff_stdin))
        pending_heredocs = []
        return pos

    while i < n:
        ch = text[i]
        if esc:
            if ch == "\n":
                if buf and buf[-1] == "\\":
                    buf.pop()
            else:
                buf.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\" and not in_s:
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            buf.append(ch)
            esc = True
            i += 1
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
            i += 1
            continue
        if not in_s and not in_d:
            prev = text[i - 1] if i > 0 else ""
            # Arithmetic contexts `$(( ... ))` and command-position `(( ... ))`:
            # bit-shift `<<` inside arithmetic must NEVER start a heredoc.
            if arith_depth > 0:
                if ch == "(":
                    arith_depth += 1
                elif ch == ")":
                    arith_depth -= 1
                buf.append(ch)
                i += 1
                continue
            if text.startswith("$((", i):
                arith_depth = 2
                buf.append("$((")
                i += 3
                continue
            if (
                sub_depth == 0
                and bracket_depth == 0
                and text.startswith("((", i)
                and (i == 0 or prev.isspace() or prev in ";|&(){}")
            ):
                arith_depth = 2
                buf.append("((")
                i += 2
                continue
            # Strip unquoted `#` comments up to newline (leaving `\n` for boundary/heredoc handling).
            if ch == "#" and sub_depth == 0 and (i == 0 or prev.isspace() or prev in ";|&(){}"):
                while i < n and text[i] != "\n":
                    i += 1
                continue
            # Preserve here-strings `<<<` without mistaking the trailing `<<` for a heredoc.
            if ch == "<" and text.startswith("<<<", i):
                if sub_depth == 0 and bracket_depth == 0:
                    cur_fd_map[_preceding_fd(buf)] = None
                buf.append("<<<")
                i += 3
                continue
            # Detect heredoc redirections `<<DELIM`, `<<'DELIM'`, `<<-DELIM`.
            # Per POSIX shell word rules, `#` inside an active word (e.g. `<<EOF#1`) is part of the delimiter.
            if ch == "<" and text.startswith("<<", i) and sub_depth == 0 and bracket_depth == 0:
                fd = _preceding_fd(buf)
                redir_seq += 1
                this_order = redir_seq
                cur_fd_map[fd] = this_order
                j = i + 2
                strip_tabs = False
                if j < n and text[j] == "-":
                    strip_tabs = True
                    j += 1
                while j < n and text[j] in " \t":
                    j += 1
                delim_chars: list[str] = []
                d_quote = ""
                is_quoted = False
                while j < n and text[j] != "\n" and (d_quote or text[j] not in " \t;|&()<>"):
                    c = text[j]
                    if d_quote:
                        if c == d_quote:
                            d_quote = ""
                        elif d_quote == '"' and c == "\\" and j + 1 < n and text[j + 1] != "\n":
                            j += 1
                            delim_chars.append(text[j])
                        else:
                            delim_chars.append(c)
                    elif c in "'\"":
                        is_quoted = True
                        d_quote = c
                    elif c == "\\" and j + 1 < n and text[j + 1] != "\n":
                        is_quoted = True
                        j += 1
                        delim_chars.append(text[j])
                    else:
                        delim_chars.append(c)
                    j += 1
                delim = "".join(delim_chars)
                if delim:
                    pending_heredocs.append((delim, strip_tabs, is_quoted, None, fd, this_order))
                buf.append(text[i:j])
                i = j
                continue
            # FD duplication `[N]<&M` / `[N]<&-` and non-heredoc input redirections (`<file`, `<>file`).
            if ch == "<" and sub_depth == 0 and bracket_depth == 0:
                dst_fd = _preceding_fd(buf)
                if text.startswith("<&", i):
                    k = i + 2
                    while k < n and text[k] in " \t":
                        k += 1
                    word_chars: list[str] = []
                    w_quote = ""
                    while k < n and text[k] != "\n" and (w_quote or text[k] not in " \t;|&()<>"):
                        wc = text[k]
                        if w_quote:
                            if wc == w_quote:
                                w_quote = ""
                            elif w_quote == '"' and wc == "\\" and k + 1 < n and text[k + 1] != "\n":
                                k += 1
                                word_chars.append(text[k])
                            else:
                                word_chars.append(wc)
                        elif wc in "'\"":
                            w_quote = wc
                        elif wc == "\\" and k + 1 < n and text[k + 1] != "\n":
                            k += 1
                            word_chars.append(text[k])
                        else:
                            word_chars.append(wc)
                        k += 1
                    dup_word = "".join(word_chars)
                    move_close = dup_word.endswith("-")
                    digits = dup_word[:-1] if move_close else dup_word
                    if digits and digits.isdigit():
                        src_fd = int(digits)
                        cur_fd_map[dst_fd] = cur_fd_map.get(src_fd)
                        if move_close:
                            # Bash move-FD syntax `<&3-`: duplicates FD 3 to dst_fd and closes FD 3.
                            cur_fd_map[src_fd] = None
                    else:
                        cur_fd_map[dst_fd] = None
                else:
                    cur_fd_map[dst_fd] = None
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                sub_depth += 1
                buf.append("$(")
                i += 2
                continue
            if ch == "(" and sub_depth > 0:
                sub_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")" and sub_depth > 0:
                sub_depth -= 1
                buf.append(ch)
                i += 1
                continue
            if sub_depth == 0:
                if (
                    text.startswith("[[", i)
                    and (i == 0 or prev.isspace() or prev in ";|&()")
                    and (i + 2 == n or text[i + 2].isspace())
                ):
                    bracket_depth += 1
                    buf.append("[[")
                    i += 2
                    continue
                if (
                    bracket_depth > 0
                    and text.startswith("]]", i)
                    and (i == 0 or prev.isspace())
                    and (i + 2 == n or text[i + 2].isspace() or text[i + 2] in ";|&()")
                ):
                    bracket_depth -= 1
                    buf.append("]]")
                    i += 2
                    continue
                if bracket_depth == 0:
                    if ch == "\n":
                        if "".join(buf).strip():
                            _flush("")
                        else:
                            buf = []
                        i += 1
                        if pending_heredocs:
                            i = _consume_heredocs(i)
                        continue
                    if ch == "&" and ((i > 0 and prev in "><") or (i + 1 < n and text[i + 1] == ">")):
                        buf.append(ch)
                        i += 1
                        continue
                    if ch == ";":
                        _flush(";")
                        i += 1
                        continue
                    if ch in "&|":
                        if i + 1 < n and text[i + 1] == ch:
                            _flush(ch + ch)
                            i += 2
                        else:
                            _flush(ch)
                            i += 1
                        continue
                    if ch in "()":
                        # Keep `fn()` together when `()` immediately follows a function identifier.
                        trimmed = "".join(buf).rstrip()
                        if ch == "(" and i + 1 < n and text[i + 1] == ")" and trimmed and (trimmed[-1].isalnum() or trimmed[-1] == "_"):
                            buf.append("()")
                            i += 2
                            continue
                        _flush("")
                        i += 1
                        continue
        if ch == "\n" and bracket_depth > 0:
            buf.append(" ")
            i += 1
            if pending_heredocs:
                i = _consume_heredocs(i)
            continue
        buf.append(ch)
        i += 1
    _flush("")
    return chunks


def iter_shell_logical_commands_with_heredocs(
    text: str,
) -> list[tuple[str, str, list[tuple[str, bool, str]]]]:
    """Backwards-compatible wrapper returning `(op_before, chunk, [(delim, is_quoted, body)])`."""
    return [
        (op, chunk, [(delim, is_quoted, body) for delim, is_quoted, body, _eff in heredocs])
        for op, chunk, heredocs in iter_shell_logical_commands_with_heredocs_meta(text)
    ]


def iter_shell_logical_commands(text: str) -> list[tuple[str, str]]:
    """Split a (possibly multi-line) shell script into `(op_before, chunk)` logical commands."""
    return [(op, chunk) for op, chunk, _ in iter_shell_logical_commands_with_heredocs_meta(text)]
