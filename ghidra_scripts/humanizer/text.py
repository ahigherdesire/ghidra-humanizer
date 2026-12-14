"""
Small text helpers that understand just enough C to be safe.

Ghidra prints very regular code: one statement per line, two spaces of
indent per level, and an opening brace at the end of the line. That
regularity lets us work line by line instead of writing a full C parser.

The one thing we must never do is change text inside a string literal
like "local_10" or inside a comment. Every helper here skips those.
"""
from __future__ import print_function

import re

IDENT = re.compile(r'[A-Za-z_]\w*')


def split_code(line):
    """Split a line into pieces: (True, code) or (False, string/comment).

    Example:  puts("hi, there"); /* x */
          ->  [(True, 'puts('), (False, '"hi, there"'), (True, '); '),
               (False, '/* x */')]
    """
    parts = []
    buf = []
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c == '"' or c == "'":
            # Find the end of the literal, skipping escaped characters.
            j = i + 1
            while j < n and line[j] != c:
                if line[j] == '\\':
                    j += 1
                j += 1
            if buf:
                parts.append((True, ''.join(buf)))
                buf = []
            parts.append((False, line[i:j + 1]))
            i = j + 1
            continue
        if line.startswith('/*', i):
            j = line.find('*/', i + 2)
            j = n if j < 0 else j + 2
            if buf:
                parts.append((True, ''.join(buf)))
                buf = []
            parts.append((False, line[i:j]))
            i = j
            continue
        if line.startswith('//', i):
            if buf:
                parts.append((True, ''.join(buf)))
                buf = []
            parts.append((False, line[i:]))
            break
        buf.append(c)
        i += 1
    if buf:
        parts.append((True, ''.join(buf)))
    return parts


def code_only(line):
    """The line with every string and comment blanked out (same length).

    Handy for searching: positions in the result match the real line.
    """
    out = []
    for is_code, piece in split_code(line):
        if is_code:
            out.append(piece)
        elif piece.startswith('"') or piece.startswith("'"):
            out.append(piece[0] + ' ' * (len(piece) - 2) + piece[-1:])
        else:
            out.append(' ' * len(piece))
    return ''.join(out)


def sub_code(pattern, repl, line, count=0):
    """re.sub, but only on the code parts of the line."""
    if isinstance(pattern, str) or not hasattr(pattern, 'sub'):
        pattern = re.compile(pattern)
    out = []
    for is_code, piece in split_code(line):
        if is_code:
            piece = pattern.sub(repl, piece, count)
        out.append(piece)
    return ''.join(out)


def rename_word(line, old, new):
    """Replace the whole word `old` with `new` in code (not in strings)."""
    if old not in line:
        return line
    return sub_code(r'\b' + re.escape(old) + r'\b', new, line)


def has_word(line, word):
    if word not in line:
        return False
    return re.search(r'\b' + re.escape(word) + r'\b', code_only(line)) is not None


def count_word(line, word):
    if word not in line:
        return 0
    return len(re.findall(r'\b' + re.escape(word) + r'\b', code_only(line)))


def idents(line):
    return IDENT.findall(code_only(line))


def indent_of(line):
    return len(line) - len(line.lstrip(' '))


def match_paren(text, start):
    """Index of the bracket that closes the one at text[start], or -1."""
    open_c = text[start]
    close_c = {'(': ')', '[': ']', '{': '}'}[open_c]
    depth = 0
    masked = code_only(text)
    for i in range(start, len(masked)):
        c = masked[i]
        if c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top(text, sep=','):
    """Split on `sep` but only where it is not inside brackets or strings."""
    parts = []
    depth = 0
    last = 0
    masked = code_only(text)
    for i, c in enumerate(masked):
        if c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
        elif c == sep and depth == 0:
            parts.append(text[last:i])
            last = i + 1
    parts.append(text[last:])
    return parts


def find_calls(line, name=None):
    """Yield (name, start, open_paren, close_paren) for calls in a line."""
    masked = code_only(line)
    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', masked):
        fname = m.group(1)
        if fname in C_KEYWORDS:
            continue
        if name is not None and fname != name:
            continue
        open_i = m.end() - 1
        close_i = match_paren(line, open_i)
        if close_i < 0:
            continue
        yield fname, m.start(1), open_i, close_i


def call_args(line, open_i, close_i):
    inner = line[open_i + 1:close_i]
    if not inner.strip():
        return []
    return [a.strip() for a in split_top(inner)]


def brace_delta(line):
    masked = code_only(line)
    return masked.count('{') - masked.count('}')


def block_end(lines, i):
    """Given lines[i] opens a block with '{', return the index of the line
    that closes it (the line where brace depth returns to where it was)."""
    depth = 0
    for j in range(i, len(lines)):
        masked = code_only(lines[j])
        for c in masked:
            if c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    return j
    return len(lines) - 1


def strip_parens(expr):
    """'((a < b))' -> 'a < b' (only when the outer parens wrap everything)."""
    expr = expr.strip()
    while expr.startswith('(') and match_paren(expr, 0) == len(expr) - 1:
        expr = expr[1:-1].strip()
    return expr


C_KEYWORDS = set('''
auto break case char const continue default do double else enum extern float
for goto if inline int long register restrict return short signed sizeof
static struct switch typedef union unsigned void volatile while bool true false
NULL main
'''.split())


# ---------------------------------------------------------------------------
# A tiny expression tokenizer, used to check operator precedence before we
# rewrite "x = x + a" into "x += a" or flip a comparison around.
# ---------------------------------------------------------------------------

_TOKEN = re.compile(r'''
    (?P<s>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
  | (?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+\.?\d*(?:[eE][-+]?\d+)?[uUlLfF]*)
  | (?P<id>[A-Za-z_]\w*)
  | (?P<op>->|\+\+|--|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|[-+*/%&|^~!<>=?:.,;()\[\]{}])
  | (?P<ws>\s+)
''', re.X)

BINARY_PREC = {
    '*': 3, '/': 3, '%': 3,
    '+': 4, '-': 4,
    '<<': 5, '>>': 5,
    '<': 6, '>': 6, '<=': 6, '>=': 6,
    '==': 7, '!=': 7,
    '&': 8, '^': 9, '|': 10, '&&': 11, '||': 12,
    '?': 13, ':': 13,
    '=': 14, '+=': 14, '-=': 14, '*=': 14, '/=': 14, '%=': 14,
    '&=': 14, '|=': 14, '^=': 14, '<<=': 14, '>>=': 14,
    ',': 15,
}


def tokenize(expr):
    toks = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m:
            toks.append(('?', expr[pos]))
            pos += 1
            continue
        pos = m.end()
        kind = m.lastgroup
        if kind == 'ws':
            continue
        toks.append((kind, m.group(kind)))
    return toks


def top_level_binary_ops(expr):
    """List the binary operators that sit at the outermost level of expr.

    'a + b * c'   -> ['+', '*']   (both are outside any brackets)
    'f(a + b) * 2' -> ['*']
    '-x'           -> []          (unary minus is not a binary operator)
    """
    ops = []
    depth = 0
    prev = None  # previous token kind at depth 0: 'value' or 'op'
    for kind, tok in tokenize(expr):
        if tok in ('(', '['):
            depth += 1
            continue
        if tok in (')', ']'):
            depth -= 1
            if depth == 0:
                prev = 'value'
            continue
        if depth:
            continue
        if kind in ('id', 'num', 's'):
            prev = 'value'
        elif kind == 'op':
            if tok in BINARY_PREC and prev == 'value':
                ops.append(tok)
                prev = 'op'
            elif tok in ('++', '--') and prev == 'value':
                pass  # postfix
            elif tok in ('.', '->'):
                prev = 'op'
            else:
                prev = 'op'
    return ops


def lowest_prec(expr):
    ops = top_level_binary_ops(expr)
    if not ops:
        return 0
    return max(BINARY_PREC[o] for o in ops)
