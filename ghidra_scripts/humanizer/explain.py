"""
Beginner comments and final formatting.
"""
from __future__ import print_function

import re

from . import knowledge as kb
from .text import code_only, find_calls, indent_of, match_paren, sub_code


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

def _hex_to_dec(code):
    """0x28 -> 40, but keep hex where it means bits: 0xff, x & 0xf0, 1 << 0x3..."""
    def fix(m):
        value = int(m.group(1), 16)
        start, end = m.start(), m.end()
        before = code[:start].rstrip()
        after = code[end:].lstrip()
        if value < 10:
            return str(value)
        bitwise_before = (before.endswith(('&', '|', '^', '<<', '>>', '~', '&=', '|=', '^=')) and
                          not before.endswith(('&&', '||')))
        bitwise_after = (after.startswith(('&', '|', '^', '<<', '>>')) and
                         not after.startswith(('&&', '||')))
        if bitwise_before or bitwise_after:
            return m.group(0)
        digits = m.group(1).lower().lstrip('0')
        mask_like = len(digits) >= 2 and set(digits) <= set('f0') and digits[0] == 'f'
        if mask_like or value >= 0x100000:
            return m.group(0)
        return str(value)
    return re.sub(r'(?<![\w.])0x([0-9a-fA-F]+)(?![\w.])', fix, code)


def _space_commas(line):
    """f(a,b,"x") -> f(a, b, "x")   (commas inside strings are left alone)"""
    masked = code_only(line)
    out = []
    for i, c in enumerate(line):
        out.append(c)
        if masked[i] == ',' and i + 1 < len(line) and line[i + 1] not in ' \n':
            out.append(' ')
    return ''.join(out)


def _drop_outer_parens(line):
    """x = (a | b);  ->  x = a | b;      return (x);  ->  return x;"""
    m = re.match(r'^(\s*(?:return |[^=;(]*[^=!<>+\-*/%&|^]= ))(\(.*\));(\s*//.*)?$', line)
    if m and match_paren(m.group(2), 0) == len(m.group(2)) - 1:
        inner = m.group(2)[1:-1]
        # keep "(int)x" style casts: only drop if what's inside isn't a type
        if not re.match(r'^[\w ]+\*?$', inner) or re.match(r'^\w+$', inner):
            return m.group(1) + inner + ';' + (m.group(3) or '')
    return line


def format_lines(f):
    body = f.body
    out = []
    for line in body:
        line = sub_code(r'\b(if|while|switch|for)\(', r'\1 (', line)
        line = _space_commas(line)
        line = sub_code(r'\(\s*true\s*\)', '(true)', line)
        line = sub_code(r'\b([A-Za-z_]\w*) \[', r'\1[', line)
        line = sub_code(re.compile(r'.+', re.S), lambda m: _hex_to_dec(m.group(0)), line)
        line = _drop_outer_parens(line)
        out.append(line.rstrip())

    # }            ->   } else {
    # else {
    joined = []
    for line in out:
        s = line.strip()
        if s.startswith('else') and joined and joined[-1].strip() == '}' and \
                indent_of(joined[-1]) == indent_of(line):
            joined[-1] = joined[-1].rstrip() + ' ' + s
            continue
        joined.append(line)

    # A bare "return;" at the very end of a void function does nothing.
    while joined and joined[-1].strip() == 'return;' and indent_of(joined[-1]) == 2:
        joined.pop()

    # No double blank lines.
    clean = []
    for line in joined:
        if not line.strip() and clean and not clean[-1].strip():
            continue
        clean.append(line)
    while clean and not clean[-1].strip():
        clean.pop()
    f.body = clean
    for v in f.decls:
        v.array = v.array.replace(' ', '')


# ---------------------------------------------------------------------------
# Comments for beginners
# ---------------------------------------------------------------------------

def explain_calls(f):
    """Put a one-line explanation above the first use of each library call."""
    seen = set()
    out = []
    for line in f.body:
        notes = []
        for name, _, _, _ in find_calls(line):
            if name in kb.LIBRARY and name not in seen:
                seen.add(name)
                notes.append('%s(): %s' % (name, kb.LIBRARY[name][2]))
        s = line.strip()
        if notes and (s.startswith('}') or s.startswith('else')):
            line = line + '  // ' + '; '.join(notes)
            notes = []
        for n in notes:
            out.append(' ' * indent_of(line) + '// ' + n)
        out.append(line)
    f.body = out


def _called_functions(f):
    names = []
    for line in f.body:
        for name, _, _, _ in find_calls(line):
            if name not in names and name != f.name:
                names.append(name)
    return names


def header_comment(f):
    """A short summary above the function."""
    lines = []
    if f.name == 'main':
        lines.append('// main: the program starts running here.')
        pn = [p.name for p in f.params]
        if len(pn) >= 2:
            lines.append('//   %s = how many command-line arguments there are (including the program name)' % pn[0])
            lines.append('//   %s = the arguments as strings: %s[1] is the first one you typed' % (pn[1], pn[1]))
    else:
        args = ', '.join(p.render() for p in f.params) or 'nothing'
        lines.append('// %s' % f.name)
        lines.append('//   takes:   %s' % args)
        lines.append('//   returns: %s' % ('nothing' if f.ret_type in ('void', '') else f.ret_type))
    calls = _called_functions(f)
    own = [c for c in calls if c not in kb.LIBRARY and c not in ('NULL',)]
    lib = [c for c in calls if c in kb.LIBRARY]
    if lib:
        lines.append('//   uses:    %s' % ', '.join(lib))
    if own:
        lines.append('//   calls:   %s' % ', '.join(own))
    if f.renames:
        pairs = ['%s=%s' % (new, old) for old, new in sorted(f.renames.items(), key=lambda kv: kv[1])]
        lines.append('//   renamed: ' + _wrap_list(pairs, '//            '))
    for n in f.notes:
        lines.append('//   note: ' + n)
    f.comments = [c for c in f.comments if c.strip()] + lines


def _wrap_list(items, cont, width=90):
    out = []
    cur = ''
    for it in items:
        piece = it if not cur else ', ' + it
        if cur and len(cur) + len(piece) > width - len(cont):
            out.append(cur + ',')
            cur = it
        else:
            cur += piece
    out.append(cur)
    return ('\n' + cont).join(out)
