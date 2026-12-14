"""
Structure passes: make the *shape* of the code look like a person wrote it.

    iVar1 = strcmp(a, b);               if (strcmp(a, b) == 0) {
    if (iVar1 == 0) {           ->

    local_c = local_c + 1;      ->      local_c++;

    while( true ) {                     while (i < 10) {
      if (9 < i) break;         ->
"""
from __future__ import print_function

import re

from .text import (BINARY_PREC, block_end, code_only, count_word, has_word,
                   indent_of, lowest_prec, match_paren, split_top, strip_parens,
                   tokenize, top_level_binary_ops)

TEMP_RE = re.compile(r'^[a-z]{1,6}Var\d+$')
LOOP_HEADS = ('while ', 'while(', 'for ', 'for(', 'do ', '} while', 'switch')


def _uses(lines, name):
    """[(line index, how many times)] for every line that mentions name."""
    return [(i, c) for i, c in ((i, count_word(l, name)) for i, l in enumerate(lines)) if c]


# ---------------------------------------------------------------------------
# Inline temporary variables used once
# ---------------------------------------------------------------------------

def _needs_parens(line, start, end, expr):
    """Is it safe to drop `expr` into line[start:end] without brackets?

    'a % 2' can go into 'X == 0' as 'a % 2 == 0' because % binds tighter
    than ==, but 'a + b' can't go into 'X * 2'."""
    ops = top_level_binary_ops(expr)
    if not ops:
        return False
    mine = max(BINARY_PREC[o] for o in ops)
    before = tokenize(code_only(line[:start]))
    after = tokenize(code_only(line[end:]))
    prev = before[-1][1] if before else ''
    nxt = after[0][1] if after else ''
    # What sits on each side, and how tightly does it pull on us?
    if prev in ('(', ',', '[', 'return', '', ';', '{') or (prev == '=' and True):
        left = 99
    elif prev in BINARY_PREC and len(before) >= 2 and before[-2][0] in ('id', 'num', 's') or \
            prev in BINARY_PREC and len(before) >= 2 and before[-2][1] in (')', ']'):
        left = BINARY_PREC[prev]
    else:
        return True   # unary operator, cast, ... - play it safe
    if nxt in (')', ',', ']', ';', ''):
        right = 99
    elif nxt in BINARY_PREC:
        right = BINARY_PREC[nxt]
    else:
        return True
    if ',' in ops:
        return True
    # Strictly tighter than both neighbours (or the neighbour is an
    # assignment / bracket, which is always looser).
    return not (mine < left and mine < right)


def _inline_pair(body, a, b, name, max_len):
    """body[a] is 'name = rhs;' and body[b] uses name once. Returns the new
    line for b, or None if it can't be done nicely."""
    m = re.match(r'^(\s*)' + re.escape(name) + r' = (.+);\s*$', body[a])
    if not m or indent_of(body[b]) != len(m.group(1)):
        return None
    rhs = m.group(2).strip()
    if set(top_level_binary_ops(rhs)) & set(['=', '+=', '-=', '*=', '|=', '&=', '^=']):
        return None
    use_line = body[b]
    if use_line.strip().startswith(LOOP_HEADS):
        return None  # a loop condition runs many times; the call would too
    mm = re.search(r'\b' + re.escape(name) + r'\b', code_only(use_line))
    s, e = mm.start(), mm.end()
    new_expr = '(' + rhs + ')' if _needs_parens(use_line, s, e, rhs) else rhs
    new_line = use_line[:s] + new_expr + use_line[e:]
    if len(new_line) > max_len:
        return None
    return new_line


def inline_temps(f, max_len=110):
    """Ghidra stores almost every function result in a temporary (iVar1,
    uVar2, ...). When that temporary is only used on the very next line, a
    person would have just written the call in place:

        iVar1 = strcmp(a, b);          ->     if (strcmp(a, b) == 0) {
        if (iVar1 == 0) {

    Ghidra also re-uses one temporary for unrelated values. That's fine as
    long as *every* use of it is "set it, then use it on the next line"."""
    _merge_self_updates(f)
    for var in list(f.decls):
        if not TEMP_RE.match(var.name) or var.array:
            continue
        uses = _uses(f.body, var.name)
        if len(uses) < 2 or len(uses) % 2 or any(c != 1 for _, c in uses):
            continue
        pairs = [(uses[k][0], uses[k + 1][0]) for k in range(0, len(uses), 2)]
        if any(b != a + 1 for a, b in pairs):
            continue
        new_lines = [_inline_pair(f.body, a, b, var.name, max_len) for a, b in pairs]
        if any(n is None for n in new_lines):
            continue
        for (a, b), new in reversed(list(zip(pairs, new_lines))):
            f.body[b] = new
            del f.body[a]
        f.decls.remove(var)


def _merge_self_updates(f):
    """iVar1 = f(x);              ->   iVar1 = f(x) + y;
       iVar1 = iVar1 + y;"""
    body = f.body
    i = 0
    while i + 1 < len(body):
        m1 = re.match(r'^(\s*)([a-z]{1,6}Var\d+) = (.+);$', body[i])
        if m1:
            var = m1.group(2)
            m2 = re.match(r'^' + m1.group(1) + var + r' = ' + var + r' ([-+*|&^]|<<|>>) (.+);$', body[i + 1])
            if m2 and not has_word(m1.group(3), var) and not has_word(m2.group(2), var):
                first = m1.group(3)
                op = m2.group(1)
                if lowest_prec(first) and lowest_prec(first) > BINARY_PREC[op]:
                    first = '(' + first + ')'
                rest = m2.group(2)
                if lowest_prec(rest) and lowest_prec(rest) >= BINARY_PREC[op]:
                    rest = '(' + rest + ')'
                body[i] = '%s%s = %s %s %s;' % (m1.group(1), var, first, op, rest)
                del body[i + 1]
                continue
        i += 1


def remove_unused(f):
    for var in list(f.decls):
        if not _uses(f.body, var.name):
            f.decls.remove(var)


# ---------------------------------------------------------------------------
# result = 1; ... return result;   ->   return 1;
# ---------------------------------------------------------------------------

def _opener_of(body, close_i):
    """Index of the line whose '{' is closed by the '}' at the start of body[close_i]."""
    depth = 0
    for i in range(close_i, -1, -1):
        masked = code_only(body[i])
        if i == close_i:
            masked = masked[:masked.find('}') + 1]
        for c in reversed(masked):
            if c == '}':
                depth += 1
            elif c == '{':
                depth -= 1
                if depth == 0:
                    return i
    return -1


def _flows_to(body, start, target):
    """Starting just after line `start`, does the code go straight to line
    `target` without running anything else? Only '}' of if/else blocks may
    be in between (else-blocks get skipped over)."""
    i = start + 1
    while i < len(body):
        if i == target:
            return True
        s = body[i].strip()
        if not s or s.startswith('//'):
            i += 1
            continue
        if s == '}':
            opener = body[_opener_of(body, i)].strip()
            if not (opener.startswith('if (') or opener.startswith('else')):
                return False  # end of a loop: we'd go round again
            # skip any else / else-if blocks that follow
            j = i + 1
            while j < len(body) and body[j].strip().startswith('else') and \
                    indent_of(body[j]) == indent_of(body[i]):
                j = block_end(body, j) + 1
            i = j
            continue
        if s.startswith('}'):
            return False
        return False
    return False


def early_returns(f):
    """Ghidra often turns 'return 1;' into 'result = 1;' plus a single
    'return result;' at the bottom. Put the returns back where they were."""
    body = f.body
    if not body:
        return
    last = body[-1].strip()
    m = re.match(r'^return ([A-Za-z_]\w*);$', last)
    if not m or indent_of(body[-1]) != 2:
        return
    var = m.group(1)
    decl = None
    for d in f.decls:
        if d.name == var and not d.array:
            decl = d
    if decl is None:
        return
    uses = _uses(body, var)
    sets = [i for i, _ in uses if i != len(body) - 1]
    for i in sets:
        mm = re.match(r'^' + re.escape(var) + r' = (.+);$', body[i].strip())
        if not mm or has_word(mm.group(1), var) or not _flows_to(body, i, len(body) - 1):
            return
    for i in sets:
        s = body[i].strip()
        body[i] = body[i][:indent_of(body[i])] + 'return ' + s[len(var) + 3:]
    # If every path now returns, the last line is dead.
    del body[-1]
    f.decls.remove(decl)


def _ends_with_exit(lines):
    for l in reversed(lines):
        s = l.strip()
        if not s or s.startswith('//'):
            continue
        return s.startswith('return') or s.startswith('exit(') or s in ('break;', 'continue;')
    return False


def drop_else_after_return(f):
    """if (x) { ...; return 1; } else { more }   ->   if (x) { ...; return 1; }  more"""
    body = f.body
    changed = True
    while changed:
        changed = False
        for j in range(1, len(body)):
            if body[j].strip() != 'else {' or body[j - 1].strip() != '}':
                continue
            d = indent_of(body[j])
            if indent_of(body[j - 1]) != d:
                continue
            opener = _opener_of(body, j - 1)
            if opener < 0 or not body[opener].strip().startswith('if ('):
                continue
            if not _ends_with_exit(body[opener + 1:j - 1]):
                continue
            e = block_end(body, j)
            inner = [l[2:] if l.startswith('  ') else l for l in body[j + 1:e]]
            body[j:e + 1] = inner
            changed = True
            break
    f.body = body


# ---------------------------------------------------------------------------
# x = x + 1  ->  x++
# ---------------------------------------------------------------------------

COMPOUND_OPS = ['<<', '>>', '+', '-', '*', '/', '%', '&', '|', '^']


def simplify_assignment(stmt):
    """'x = x + 1' -> 'x++',  'x = x * 2' -> 'x *= 2'. Returns stmt if no luck."""
    split = split_assignment(stmt.strip())
    if not split:
        return stmt
    lhs, rhs = split
    if '(' in lhs or '=' in lhs:
        return stmt
    for op in COMPOUND_OPS:
        prefix = lhs + ' ' + op + ' '
        if not rhs.startswith(prefix):
            continue
        rest = rhs[len(prefix):].strip()
        if not rest:
            continue
        # rest must bind tighter than op, otherwise "x = x - a + b" would
        # wrongly become "x -= a + b".
        if lowest_prec(rest) and lowest_prec(rest) >= BINARY_PREC[op]:
            return stmt
        if rest in ("'\\x01'", "'\\001'"):
            rest = '1'
        if op == '+' and rest == '1':
            return lhs + '++'
        if op == '-' and rest == '1':
            return lhs + '--'
        if op == '+' and re.match(r'^-\d+$', rest):
            return '%s -= %s' % (lhs, rest[1:]) if rest != '-1' else lhs + '--'
        return '%s %s= %s' % (lhs, op, rest)
    return stmt


def split_assignment(stmt):
    """'a[i + 1] = b == c' -> ('a[i + 1]', 'b == c'). None if not 'x = y'."""
    masked = code_only(stmt)
    depth = 0
    for i, c in enumerate(masked):
        if c in '([':
            depth += 1
        elif c in ')]':
            depth -= 1
        elif c == '=' and depth == 0:
            prev = masked[i - 1:i]
            nxt = masked[i + 1:i + 2]
            if nxt == '=' or prev in ('=', '!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^'):
                return None
            lhs, rhs = stmt[:i].strip(), stmt[i + 1:].strip()
            if lhs and rhs:
                return lhs, rhs
            return None
    return None


def compound_assign(f):
    new = []
    for line in f.body:
        s = line.strip()
        ind = line[:indent_of(line)]
        if s.endswith(';') and ' = ' in s and not s.startswith(('return', 'if ', 'for ')):
            new.append(ind + simplify_assignment(s[:-1]) + ';')
            continue
        if s.startswith('for (') and s.endswith('{'):
            close = match_paren(s, 4)
            if close > 0:
                parts = split_top(s[5:close], ';')
                if len(parts) == 3:
                    step = ', '.join(simplify_assignment(p.strip()) for p in split_top(parts[2]))
                    s = 'for (%s; %s; %s)%s' % (parts[0].strip(), parts[1].strip(), step, s[close + 1:])
                    new.append(ind + s)
                    continue
        new.append(line)
    f.body = new


# ---------------------------------------------------------------------------
# Conditions:  9 < i  ->  i > 9 ,  !(a < b)  ->  a >= b
# ---------------------------------------------------------------------------

MIRROR = {'<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!='}
NEGATE = {'<': '>=', '>': '<=', '<=': '>', '>=': '<', '==': '!=', '!=': '=='}
LITERAL = r"(?:-?(?:0x[0-9a-fA-F]+|\d+)[uUlL]*|'(?:\\.|[^'\\])+'|NULL|true|false)"


def split_comparison(expr):
    """'a + 1 < b' -> ('a + 1', '<', 'b')   (None if not a single comparison)"""
    masked = code_only(expr)
    depth = 0
    found = None
    i = 0
    while i < len(masked):
        c = masked[i]
        if c in '([':
            depth += 1
        elif c in ')]':
            depth -= 1
        elif depth == 0:
            two = masked[i:i + 2]
            if two in ('&&', '||') or c == '?':
                return None
            if two in ('==', '!=', '<=', '>='):
                if found:
                    return None
                found = (i, two)
                i += 2
                continue
            if c in '<>' and two not in ('<<', '>>') and masked[i - 1:i] not in ('<', '>', '-'):
                if found:
                    return None
                found = (i, c)
        i += 1
    if not found:
        return None
    pos, op = found
    return expr[:pos].strip(), op, expr[pos + len(op):].strip()


def _split_logic(cond):
    """'a && (b || c) && d' -> ['a', '&&', '(b || c)', '&&', 'd']"""
    masked = code_only(cond)
    out = []
    depth = 0
    last = 0
    i = 0
    while i < len(masked):
        c = masked[i]
        if c in '([':
            depth += 1
        elif c in ')]':
            depth -= 1
        elif depth == 0 and masked[i:i + 2] in ('&&', '||'):
            out.append(cond[last:i].strip())
            out.append(masked[i:i + 2])
            last = i + 2
            i += 2
            continue
        i += 1
    out.append(cond[last:].strip())
    return out


def tidy_condition(cond):
    """Put the variable on the left: '9 < i' -> 'i > 9'."""
    pieces = _split_logic(cond)
    if '?' in code_only(cond):
        return cond
    out = []
    for p in pieces:
        if p in ('&&', '||'):
            out.append(p)
            continue
        if p.startswith('(') and match_paren(p, 0) == len(p) - 1:
            inner = tidy_condition(p[1:-1])
            out.append(inner if len(pieces) == 1 else '(' + inner + ')')
            continue
        if p.startswith('!(') and match_paren(p, 1) == len(p) - 1 and split_comparison(p[2:-1]):
            p = negate(p[2:-1])      # !(a == b)  ->  a != b
        cmp_ = split_comparison(p)
        if cmp_:
            left, op, right = cmp_
            simple = r'^[A-Za-z_]\w*$'
            if re.match('^' + LITERAL + '$', left) and not re.match('^' + LITERAL + '$', right):
                p = '%s %s %s' % (right, MIRROR[op], left)      # 9 < i  ->  i > 9
            elif re.match(simple, right) and '(' in left and \
                    right not in ('NULL', 'true', 'false'):
                p = '%s %s %s' % (right, MIRROR[op], left)      # strlen(s) > i  ->  i < strlen(s)
        out.append(p)
    return ' '.join(out)


def negate(cond):
    """The opposite condition, written the way a person would."""
    c = strip_parens(cond)
    cmp_ = split_comparison(c)
    if cmp_:
        left, op, right = cmp_
        return '%s %s %s' % (left, NEGATE[op], right)
    if c.startswith('!') and not c.startswith('!=') and _is_atom(c[1:]):
        return strip_parens(c[1:])
    if _is_atom(c):
        return '!' + c
    return '!(' + c + ')'


def _is_atom(expr):
    expr = expr.strip()
    if expr.startswith('(') and match_paren(expr, 0) == len(expr) - 1:
        return True
    return not top_level_binary_ops(expr) and not expr.startswith(('!', '-', '*', '&', '~'))


def _rewrite_condition_line(line, fn):
    s = line.strip()
    ind = line[:indent_of(line)]
    for head in ('if (', 'else if (', 'while (', '} while ('):
        if s.startswith(head):
            open_i = len(head) - 1
            close = match_paren(s, open_i)
            if close < 0:
                return line
            return ind + s[:open_i + 1] + fn(s[open_i + 1:close]) + s[close:]
    if s.startswith('for (') and s.endswith('{'):
        close = match_paren(s, 4)
        parts = split_top(s[5:close], ';') if close > 0 else []
        if len(parts) == 3:
            mid = fn(parts[1].strip())
            return ind + 'for (%s; %s; %s)%s' % (parts[0].strip(), mid, parts[2].strip(), s[close + 1:])
    return line


def tidy_conditions(f):
    f.body = [_rewrite_condition_line(l, tidy_condition) for l in f.body]


# ---------------------------------------------------------------------------
# Loops
# ---------------------------------------------------------------------------

def _no_continue(lines):
    return not any(has_word(l, 'continue') for l in lines)


def loops(f):
    """while (true) { if (x) break; ... }   ->  while (!x) { ... }
       while (true) { ... if (x) break; }   ->  do { ... } while (!x);
       i = 0; while (i < n) { ...; i++; }  ->  for (i = 0; i < n; i++) { ... }"""
    body = f.body
    body[:] = [l.replace('while( true )', 'while (true)') for l in body]
    changed = True
    while changed:
        changed = False
        for i, line in enumerate(body):
            s = line.strip()
            ind = line[:indent_of(line)]

            if s == 'while (true) {':
                end = block_end(body, i)
                first = body[i + 1].strip() if i + 1 < end else ''
                m = re.match(r'^if \((.*)\) break;$', first)
                if m and match_paren(first, 3) == len(first) - 8:
                    body[i] = ind + 'while (%s) {' % negate(m.group(1))
                    del body[i + 1]
                    changed = True
                    break
                last = body[end - 1].strip() if end - 1 > i else ''
                m = re.match(r'^if \((.*)\) break;$', last)
                if (m and match_paren(last, 3) == len(last) - 8 and
                        indent_of(body[end - 1]) == len(ind) + 2 and
                        _no_continue(body[i + 1:end - 1])):
                    body[i] = ind + 'do {'
                    body[end] = ind + '} while (%s);' % negate(m.group(1))
                    del body[end - 1]
                    changed = True
                    break

            m = re.match(r'^([A-Za-z_]\w*) = ([^;]+);$', s)
            if m and i + 1 < len(body):
                var = m.group(1)
                nxt = body[i + 1]
                ns = nxt.strip()
                if (indent_of(nxt) == len(ind) and ns.startswith('while (') and
                        ns.endswith('{') and has_word(ns, var)):
                    end = block_end(body, i + 1)
                    last = body[end - 1]
                    ls = last.strip()
                    if (end - 1 > i + 1 and indent_of(last) == len(ind) + 2 and
                            re.match(r'^' + var + r'(\+\+|--| [-+*/]?= .*);$', ls) and
                            _no_continue(body[i + 2:end - 1]) and
                            count_word(ls, var) <= 2):
                        cond = ns[len('while ('):match_paren(ns, 6)]
                        step = simplify_assignment(ls[:-1])
                        body[i] = ind + 'for (%s = %s; %s; %s) {' % (var, m.group(2), cond, step)
                        del body[end - 1]
                        del body[i + 1]
                        changed = True
                        break
    f.body = body


# ---------------------------------------------------------------------------
# else { if ... }  ->  else if ...
# ---------------------------------------------------------------------------

def else_if(f):
    body = f.body
    changed = True
    while changed:
        changed = False
        for j, line in enumerate(body):
            if line.strip() != 'else {':
                continue
            d = indent_of(line)
            e = block_end(body, j)
            if e - j < 3:
                continue
            first = body[j + 1]
            if indent_of(first) != d + 2 or not first.strip().startswith('if (') or \
                    not first.rstrip().endswith('{'):
                continue
            # Walk the if / else if / else chain and make sure it fills the
            # whole else block.
            k = j + 1
            while True:
                end_k = block_end(body, k)
                nxt = end_k + 1
                if nxt < e and indent_of(body[nxt]) == d + 2 and \
                        body[nxt].strip().startswith('else') and body[nxt].rstrip().endswith('{'):
                    k = nxt
                    continue
                break
            if end_k != e - 1:
                continue
            new = [line[:d] + 'else ' + first.strip()]
            for inner in body[j + 2:e]:
                new.append(inner[2:] if inner.startswith('  ') else inner)
            body[j:e + 1] = new
            changed = True
            break
    f.body = body


# ---------------------------------------------------------------------------
# Declarations:  int x; ... x = 5;  ->  int x = 5;
# ---------------------------------------------------------------------------

def declarations(f):
    """Ghidra lists every variable at the top. People usually declare a
    variable where it is first given a value, so we move them there. Unused
    variables (often left over after our clean-up) are deleted."""
    body = f.body
    for var in list(f.decls):
        uses = _uses(body, var.name)
        if not uses:
            f.decls.remove(var)
            continue
        if var.array:
            continue
        first, _ = uses[0]
        line = body[first]
        s = line.strip()
        d = indent_of(line)
        decl = var.render()

        prev = [b.strip() for b in body[:first] if b.strip()]
        after_label = prev and prev[-1].endswith(':')   # "case 1: int x;" is not allowed in C

        m = re.match(r'^' + re.escape(var.name) + r' = (.+);$', s)
        if m and not after_label and not has_word(m.group(1), var.name):
            scope_end = len(body)
            for k in range(first + 1, len(body)):
                if body[k].strip() and indent_of(body[k]) < d:
                    scope_end = k
                    break
            if all(first <= i < scope_end for i, _ in uses):
                body[first] = line[:d] + decl + ' = ' + m.group(1) + ';'
                f.decls.remove(var)
                continue

        if s.startswith('for (' + var.name + ' = ') and s.endswith('{'):
            end = block_end(body, first)
            if all(first <= i <= end for i, _ in uses):
                body[first] = line[:d] + 'for (' + decl + s[len('for (' + var.name):]
                f.decls.remove(var)
                continue
    f.body = body
