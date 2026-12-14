"""
Clean-up passes: delete compiler junk and undo compiler tricks.

None of these change what the program does. They remove things the
*compiler* added (stack protectors, "_chk" functions, ...) that the original
programmer never wrote, and rewrite Ghidra-only notation into normal C.
"""
from __future__ import print_function

import re

from . import knowledge as kb
from .text import (block_end, call_args, code_only, find_calls, has_word,
                   indent_of, match_paren, split_top, sub_code, top_level_binary_ops)

# ---------------------------------------------------------------------------
# Ghidra warnings
# ---------------------------------------------------------------------------

WARNING_NOTES = [
    ('Could not recover jumptable',
     'the decompiler could not fully work out a switch statement in here'),
    ('bad instruction data',
     'part of this function could not be decoded (could be obfuscated, or data mixed in with code)'),
    ('Treating indirect jump as call',
     'there is a jump through a pointer here that the decompiler shows as a function call'),
]


def drop_warnings(f):
    """Remove Ghidra's /* WARNING: ... */ comments. A few are worth knowing
    about, so they turn into a plain-English note at the top instead."""
    def is_warning(line):
        s = line.strip()
        return s.startswith('/* WARNING') or s.startswith('// WARNING')

    for line in f.comments + f.body:
        if is_warning(line):
            for key, text in WARNING_NOTES:
                if key in line:
                    f.note(text)
    f.comments = [l for l in f.comments if not is_warning(l)]
    f.body = [l for l in f.body if not is_warning(l)]
    # Keep real comments (e.g. ones you typed in Ghidra) but use // style.
    new_body = []
    for line in f.body:
        s = line.strip()
        if s.startswith('/*') and s.endswith('*/') and s.count('/*') == 1:
            new_body.append(' ' * indent_of(line) + '// ' + s[2:-2].strip())
        else:
            new_body.append(line)
    f.body = new_body


# ---------------------------------------------------------------------------
# Stack protector ("stack canary")
# ---------------------------------------------------------------------------

CANARY_LOAD = re.compile(
    r'^\s*(\w+) = \*\([^)]*\)\((in_[FG]S_OFFSET) \+ (?:0x28|0x14|40|20)\);\s*$')


def _canary_vars(f):
    names = []
    for line in f.body:
        m = CANARY_LOAD.match(line)
        if m:
            names.append((m.group(1), m.group(2)))
    return names


def remove_stack_canary(f):
    """The compiler adds a hidden "canary" value to catch buffer overflows:

        local_10 = *(long *)(in_FS_OFFSET + 0x28);      <- save it
        ...
        if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
            __stack_chk_fail();                          <- crash if changed
        }

    The programmer never wrote this, so we delete it."""
    for var, reg in _canary_vars(f):
        body = f.body
        out = []
        i = 0
        while i < len(body):
            line = body[i]
            s = line.strip()
            if CANARY_LOAD.match(line):
                i += 1
                continue
            if s.startswith('if (') and s.endswith('{') and has_word(s, var) and reg in s:
                end = block_end(body, i)
                inside = [b.strip() for b in body[i + 1:end] if b.strip()]
                checks_fail = '!=' in s
                if checks_fail or all('__stack_chk_fail' in b or b.startswith('//') for b in inside):
                    # if (canary changed) { __stack_chk_fail(); }  -> delete all of it
                    i = end + 1
                    continue
                # if (canary ok) { return x; }  __stack_chk_fail();
                # -> keep the body, drop the check
                for b in body[i + 1:end]:
                    out.append(b[2:] if b.startswith('  ') else b)
                i = end + 1
                while i < len(body) and (body[i].strip().startswith('//') or
                                         '__stack_chk_fail' in body[i] or not body[i].strip()):
                    i += 1
                continue
            out.append(line)
            i += 1
        f.body = out
    f.body = [l for l in f.body if not re.match(r'^\s*__stack_chk_fail\(\);\s*$', l)]

    # Windows version: local_8 = DAT_xxx ^ (ulonglong)auStack_xx;  ...
    #                  __security_check_cookie(local_8 ^ (ulonglong)auStack_xx);
    cookie_vars = set()
    for line in f.body:
        m = re.match(r'^\s*__security_check_cookie\((\w+)', line)
        if m:
            cookie_vars.add(m.group(1))
    if cookie_vars:
        keep = []
        for line in f.body:
            s = line.strip()
            if s.startswith('__security_check_cookie('):
                continue
            m = re.match(r'^(\w+) = (?:DAT|_DAT|__security_cookie)\w* \^ ', s)
            if m and m.group(1) in cookie_vars:
                continue
            keep.append(line)
        f.body = keep


# ---------------------------------------------------------------------------
# Hardened library calls:  __printf_chk(1, "...")  ->  printf("...")
# ---------------------------------------------------------------------------

def _rewrite_calls(line, names, fn):
    """Call fn(name, args) for each call to one of `names`; if it returns a
    string, that replaces the whole call. Handles nested calls."""
    for _ in range(20):
        changed = False
        for name, start, open_i, close_i in find_calls(line):
            if name not in names:
                continue
            new = fn(name, call_args(line, open_i, close_i))
            if new is not None:
                line = line[:start] + new + line[close_i + 1:]
                changed = True
                break
        if not changed:
            break
    return line


def unwrap_chk_calls(f):
    def fix(name, args):
        new_name, pick = kb.CHK_WRAPPERS[name]
        try:
            args = pick(args)
        except IndexError:
            return None
        return '%s(%s)' % (new_name, ', '.join(args))
    names = set(kb.CHK_WRAPPERS)
    f.body = [_rewrite_calls(l, names, fix) if '__' in l else l for l in f.body]


# ---------------------------------------------------------------------------
# main(argc, argv)
# ---------------------------------------------------------------------------

def fix_main(f):
    """In main(), the first two parameters are always argc and argv. Ghidra
    often types argv as a plain number and writes argv[1] like this:

        *(undefined8 *)(param_2 + 8)       ->   argv[1]
    """
    f.forced_names = getattr(f, 'forced_names', {})
    if f.name not in ('main', 'wmain', '_main') or len(f.params) < 2:
        return
    argc, argv = f.params[0], f.params[1]
    f.forced_names[argc.name] = 'argc'
    f.forced_names[argv.name] = 'argv'
    argc.ctype = 'int'
    if len(f.params) >= 3:
        f.forced_names[f.params[2].name] = 'envp'
        f.params[2].ctype = 'char **'
    if f.ret_type in ('undefined8', 'undefined4', 'long', 'ulong', 'uint', 'undefined'):
        f.ret_type = 'int'
    if argv.is_pointer:
        argv.ctype = 'char **'
        return
    ptr_size = 4 if argv.ctype in ('int', 'uint', 'undefined4') else 8
    argv.ctype = 'char **'
    name = re.escape(argv.name)

    def index(m):
        off = int(m.group(1), 0)
        if off % ptr_size:
            return m.group(0)
        return '%s[%d]' % (argv.name, off // ptr_size)

    pat_off = re.compile(r'\*\([^()]*?\)\(' + name + r' \+ (0x[0-9a-fA-F]+|\d+)\)')
    pat_zero = re.compile(r'\*\([^()]*?\)' + name + r'\b(?!\s*\+)')
    new = []
    for line in f.body:
        line = sub_code(pat_off, index, line)
        line = sub_code(pat_zero, argv.name + '[0]', line)
        line = sub_code(r'\(\w+\)' + name + r'\b', argv.name, line)
        new.append(line)
    f.body = new


# ---------------------------------------------------------------------------
# Small rewrites
# ---------------------------------------------------------------------------

NULL_CAST = re.compile(r'\((?:const )?[A-Za-z_][\w ]*?\s*\*+\)\s*0(?:x0+)?\b(?!\.)')


def null_pointers(f):
    """(char *)0x0  ->  NULL"""
    f.body = [sub_code(NULL_CAST, 'NULL', l) if '0' in l else l for l in f.body]


_POINTER_SIZED = ('long', 'ulong', 'undefined8', 'longlong', 'ulonglong', 'void *', 'undefined *')
_DEREF = re.compile(r'\*\(([A-Za-z_][\w ]*?) \*\)(?=\()')


def _size_of(ctype):
    ctype = ctype.strip()
    if ctype.endswith('*'):
        return 8
    return kb.SIZES.get(ctype)


def _strip_cast(expr):
    m = re.match(r'^\((?:long|ulong|int|uint|longlong|ulonglong|sizetype)\)\s*(.*)$', expr.strip())
    return m.group(1).strip() if m else expr.strip()


def _accesses(line):
    """Find '*(T *)(base + offset)' in a line.

    Yields (start, end, T, base, index) where index is the array index if
    the offset is "index * sizeof(T)", or None if it isn't."""
    masked = code_only(line)
    for m in _DEREF.finditer(masked):
        open_i = m.end()
        close_i = match_paren(line, open_i)
        if close_i < 0:
            continue
        inner = line[open_i + 1:close_i]
        parts = split_top(inner, '+')
        if len(parts) < 2:
            continue
        base = _strip_cast(parts[0])
        if not re.match(r'^[A-Za-z_]\w*$', base):
            continue
        offset = '+'.join(parts[1:]).strip()
        ctype = m.group(1).strip()
        size = _size_of(ctype)
        index = None
        mm = re.match(r'^(.*?)\s*\*\s*(\d+|0x[0-9a-fA-F]+)$', offset)
        if size and mm and int(mm.group(2), 0) == size and not top_level_binary_ops(_strip_cast(mm.group(1))):
            index = _strip_cast(mm.group(1))
        elif re.match(r'^(\d+|0x[0-9a-fA-F]+)$', offset) and size and int(offset, 0) % size == 0:
            index = str(int(offset, 0) // size)
        elif size == 1:
            index = _strip_cast(offset)
            if index.startswith('(') and match_paren(index, 0) == len(index) - 1:
                index = index[1:-1]
        yield m.start(), close_i + 1, ctype, base, index, offset


def pointer_indexing(f):
    """*(int *)(ptr + (long)i * 4)  ->  ptr[i]

    This is how array access looks after the compiler is done with it:
    "start address + index * size of one item". If a variable is only ever
    used like that, we also fix its type (void *ptr -> int *ptr)."""
    # 1. Which element types is each variable accessed with?
    seen = {}
    for line in f.body:
        for _, _, ctype, base, index, offset in _accesses(line):
            entry = seen.setdefault(base, {'types': set(), 'all_index': True, 'scaled': False})
            entry['types'].add(ctype)
            if index is None:
                entry['all_index'] = False
            elif not re.match(r'^\d+$', index):
                entry['scaled'] = True
    # *(T *)ptr is ptr[0]
    for line in f.body:
        for m in re.finditer(r'\*\(([A-Za-z_][\w ]*?) \*\)([A-Za-z_]\w*)\b(?!\s*[\[(])', code_only(line)):
            if m.group(2) in seen:
                seen[m.group(2)]['types'].add(m.group(1).strip())

    # 2. Retype variables that are clearly arrays of one type.
    retyped = {}
    for name, info in seen.items():
        var = f.find_var(name)
        if var is None or var.array or len(info['types']) != 1 or not info['all_index'] or not info['scaled']:
            continue
        if var.ctype.replace(' ', '') not in [t.replace(' ', '') for t in _POINTER_SIZED]:
            continue
        elem = list(info['types'])[0]
        # Every other use must be "plain" (passed along, compared, freed),
        # never "name + 8" - with the new type that would mean something else.
        ok = True
        for line in f.body:
            rest = code_only(line)
            for start, end, _, base, _, _ in sorted(_accesses(line), reverse=True):
                if base == name:
                    rest = rest[:start] + ' ' * (end - start) + rest[end:]
            rest = re.sub(r'\*\(' + re.escape(elem) + r' \*\)' + re.escape(name) + r'\b', '', rest)
            for m in re.finditer(r'\b' + re.escape(name) + r'\b', rest):
                around = rest[max(0, m.start() - 3):m.start()] + rest[m.end():m.end() + 3]
                if re.search(r'[-+]', around.replace('->', '')):
                    ok = False
        if ok:
            var.ctype = elem + ' *'
            retyped[name] = elem

    new = []
    for line in f.body:
        for start, end, ctype, base, index, offset in sorted(_accesses(line), reverse=True):
            if index is None:
                continue
            var = f.find_var(base)
            if retyped.get(base) == ctype or (var is not None and var.base_type == ctype and
                                              (var.array or var.is_pointer)):
                line = line[:start] + '%s[%s]' % (base, index) + line[end:]
            elif not re.match(r'^\d+$', index) and _size_of(ctype) != 1:
                line = line[:start] + '((%s *)%s)[%s]' % (ctype, base, index) + line[end:]
        for name, elem in retyped.items():
            line = sub_code(r'\*\(' + re.escape(elem) + r' \*\)' + re.escape(name) + r'\b(?!\s*[\[(])',
                            name + '[0]', line)
            line = sub_code(r'\((?:long|ulong|void \*|undefined8)\)' + re.escape(name) + r'\b', name, line)
            # malloc(40) -> malloc(10 * sizeof(int))
            m = re.match(r'^(\s*)' + re.escape(name) + r' = (?:\([^)]*\))?malloc\((0x[0-9a-fA-F]+|\d+)\);$', line)
            size = _size_of(elem)
            if m and size and size > 1 and int(m.group(2), 0) % size == 0:
                line = '%s%s = malloc(%d * sizeof(%s));' % (m.group(1), name, int(m.group(2), 0) // size, elem)
        new.append(line)
    f.body = new


def resolve_globals(f, resolve):
    """printf(&DAT_00102010, x)  ->  printf("%d", x)

    Only works inside Ghidra, which can look at what is stored at that
    address. Only function arguments are touched: a bare DAT_ somewhere else
    is usually a global variable, not text."""
    if resolve is None:
        return
    cache = {}
    target = re.compile(r'^&?((?:DAT|s|u)_[0-9a-fA-F]{4,}|(?:s|u)_\w+_[0-9a-fA-F]{4,})$')

    def lookup(name):
        if name not in cache:
            try:
                cache[name] = resolve(name)
            except Exception:
                cache[name] = None
        return cache[name]

    def fix(name, args):
        changed = False
        new_args = []
        for a in args:
            m = target.match(a)
            if m and (a.startswith('&') or not m.group(1).startswith('DAT_')):
                value = lookup(m.group(1))
                if value is not None:
                    a = value
                    changed = True
            new_args.append(a)
        return '%s(%s)' % (name, ', '.join(new_args)) if changed else None

    new = []
    for line in f.body:
        if '_' in line:
            names = set(n for n, _, _, _ in find_calls(line))
            for _ in range(10):
                before = line
                for n in list(names):
                    line = _rewrite_calls(line, set([n]), fix)
                if line == before:
                    break
        new.append(line)
    f.body = new


def bool_compares(f):
    """bVar1 == false  ->  !bVar1     bVar1 != false  ->  bVar1"""
    pats = [
        (r'\b([A-Za-z_][\w\[\]]*) == false\b', r'!\1'),
        (r'\b([A-Za-z_][\w\[\]]*) != true\b', r'!\1'),
        (r'\b([A-Za-z_][\w\[\]]*) != false\b', r'\1'),
        (r'\b([A-Za-z_][\w\[\]]*) == true\b', r'\1'),
    ]
    new = []
    for line in f.body:
        if 'true' in line or 'false' in line:
            for a, b in pats:
                line = sub_code(a, b, line)
        new.append(line)
    f.body = new


CHAR_SOURCES = ('getchar', 'getc', 'fgetc', 'tolower', 'toupper', 'getch', '_getch')
_CHAR_NAMES = {0: "'\\0'", 9: "'\\t'", 10: "'\\n'", 13: "'\\r'", 39: "'\\''", 92: "'\\\\'"}


def _char_literal(n):
    if n in _CHAR_NAMES:
        return _CHAR_NAMES[n]
    if 32 <= n < 127:
        return "'%s'" % chr(n)
    return None


def char_literals(f):
    """ch == 10  ->  ch == '\\n'    putchar(65) -> putchar('A')    c == -1 -> c == EOF

    Only for things we know hold characters: char variables, elements of
    char arrays/strings, and results of getchar() & friends."""
    charish = set()
    eof_vars = set()
    for v in f.all_vars():
        if v.base_type in ('char', 'unsigned char', 'signed char') and not v.ctype.endswith('**'):
            charish.add(v.name)
    for line in f.body:
        m = re.match(r'^\s*(?:[\w ]+ )?([A-Za-z_]\w*) = (\w+)\(', line)
        if m and m.group(2) in CHAR_SOURCES:
            charish.add(m.group(1))
            if m.group(2) not in ('tolower', 'toupper'):
                eof_vars.add(m.group(1))
    names = '|'.join(re.escape(n) for n in sorted(charish, key=len, reverse=True))
    if names:
        thing = r'(\b(?:%s)\b(?:\[[^\]]*\])?|\*(?:%s)\b)' % (names, names)
        number = r'(-?\d+)'
        fwd = re.compile(thing + r'(\s*(?:==|!=|<=|>=|<|>|=)\s*)' + number + r'(?![\w.])')
        back = re.compile(r'(?<![\w.])' + number + r'(\s*(?:==|!=|<=|>=|<|>)\s*)' + thing)

    def lit(num, var):
        n = int(num)
        base = re.sub(r'[\[*].*', '', var.lstrip('*'))
        if n == -1 and base in eof_vars:
            return 'EOF'
        if n == 0 and '[' not in var and not var.startswith('*'):
            return num   # ch == 0 stays 0, but str[i] == 0 becomes '\\0'
        return _char_literal(n) or num

    new = []
    for line in f.body:
        if names:
            line = sub_code(fwd, lambda m: m.group(1) + m.group(2) + lit(m.group(3), m.group(1)), line)
            line = sub_code(back, lambda m: lit(m.group(1), m.group(3)) + m.group(2) + m.group(3), line)
        line = sub_code(r'\b(putchar|putc|fputc)\((\d+)(?=[,)])',
                        lambda m: m.group(1) + '(' + (_char_literal(int(m.group(2))) or m.group(2)), line)
        new.append(line)
    f.body = new


_SIZE_TYPES = {1: 'unsigned char', 2: 'unsigned short', 4: 'unsigned int', 8: 'unsigned long'}
_SIGNED_TYPES = {1: 'char', 2: 'short', 4: 'int', 8: 'long'}


def _split_sizes(digits):
    """'48' -> (4, 8) ; '816' -> (8, 16) ; '1616' -> (16, 16)"""
    for cut in range(1, len(digits)):
        a, b = digits[:cut], digits[cut:]
        if a in ('1', '2', '4', '8', '16', '32') and b in ('1', '2', '4', '8', '16', '32'):
            return int(a), int(b)
    return None


def _wrap(expr):
    expr = expr.strip()
    if re.match(r'^[\w.\[\]>-]+$', expr) and '-' not in expr.replace('->', ''):
        return expr
    if expr.startswith('(') and match_paren(expr, 0) == len(expr) - 1:
        return expr
    return '(' + expr + ')'


def ghidra_helpers(f):
    """Rewrite Ghidra's made-up helpers into normal casts and shifts.

        ZEXT48(x)       ->  (unsigned long)x
        SEXT48(x)       ->  (long)x
        SUB84(x, 0)     ->  (unsigned int)x
        SUB84(x, 4)     ->  (unsigned int)(x >> 32)
        CONCAT44(a, b)  ->  ((unsigned long)a << 32 | b)
    """
    def fix(name, args):
        m = re.match(r'^(ZEXT|SEXT|SUB|CONCAT)(\d+)$', name)
        if not m:
            return None
        sizes = _split_sizes(m.group(2))
        if not sizes:
            return None
        a, b = sizes
        kind = m.group(1)
        if kind == 'ZEXT' and len(args) == 1 and b in _SIZE_TYPES:
            return '(%s)%s' % (_SIZE_TYPES[b], _wrap(args[0]))
        if kind == 'SEXT' and len(args) == 1 and b in _SIGNED_TYPES:
            return '(%s)%s' % (_SIGNED_TYPES[b], _wrap(args[0]))
        if kind == 'SUB' and len(args) == 2 and b in _SIZE_TYPES:
            try:
                shift = int(args[1], 0) * 8
            except ValueError:
                return None
            if shift == 0:
                return '(%s)%s' % (_SIZE_TYPES[b], _wrap(args[0]))
            return '(%s)(%s >> %d)' % (_SIZE_TYPES[b], _wrap(args[0]), shift)
        if kind == 'CONCAT' and len(args) == 2 and (a + b) in _SIZE_TYPES:
            return '((%s)%s << %d | %s)' % (_SIZE_TYPES[a + b], _wrap(args[0]), b * 8, _wrap(args[1]))
        return None

    names = set()
    for line in f.body:
        for name, _, _, _ in find_calls(line):
            if re.match(r'^(ZEXT|SEXT|SUB|CONCAT)\d+$', name):
                names.add(name)
    if names:
        f.body = [_rewrite_calls(l, names, fix) for l in f.body]


def note_leftovers(f):
    """Explain anything scary that is still left in the code."""
    for line in f.body:
        for name, _, open_i, close_i in find_calls(line):
            fi = kb.PRINTF_LIKE.get(name, kb.SCANF_LIKE.get(name))
            args = call_args(line, open_i, close_i)
            if fi is not None and fi < len(args) and re.match(r'^&?DAT_', args[fi]):
                f.note('%s is text stored in the program (probably a format like "%%d") - '
                       'double-click it in Ghidra to see it' % args[fi].lstrip('&'))
    text = '\n'.join(code_only(l) for l in [f.signature()] + [d.render() for d in f.decls] + f.body)
    checks = [
        ('CONCAT', r'\bCONCAT\d+\('), ('SUB', r'\bSUB\d+\('), ('ZEXT', r'\bZEXT\d+\('),
        ('SEXT', r'\bSEXT\d+\('), ('CARRY', r'\bCARRY\d+\('), ('SCARRY', r'\bSCARRY\d+\('),
        ('SBORROW', r'\bSBORROW\d+\('), ('POPCOUNT', r'\bPOPCOUNT\('),
        ('code', r'\bcode\s*\*'), ('in_', r'\bin_[A-Z]\w*'), ('unaff_', r'\bunaff_\w+'),
        ('extraout_', r'\bextraout_\w+'), ('goto', r'\bgoto\b'),
        ('struct', r'\*\([\w ]+\*+\)\(\w+ \+ (?:\d+|0x[0-9a-fA-F]+)\)'),
    ]
    for key, pat in checks:
        if re.search(pat, text):
            f.note(kb.GHIDRA_HELPERS[key])


# ---------------------------------------------------------------------------
# Casts
# ---------------------------------------------------------------------------

# Casts between whole-number types that only exist because the compiler
# works with fixed register sizes. They make the code look scary but don't
# change what it means in normal use.
NOISY_CASTS = ('int', 'uint', 'long', 'ulong', 'longlong', 'ulonglong',
               'undefined4', 'undefined8', 'size_t', 'ssize_t', 'sizetype')

_CAST = re.compile(r'\((' + '|'.join(NOISY_CASTS) + r')\)\s*(?=[A-Za-z_(*&-])')


def _operand_end(text, i):
    """Given text[i:] starts an operand (a, a[1], f(x), (a + b), *p), return
    the index just after it."""
    n = len(text)
    while i < n and text[i] in '*&-':
        i += 1
    if i < n and text[i] == '(':
        j = match_paren(text, i)
        return -1 if j < 0 else j + 1
    m = re.compile(r'[A-Za-z_]\w*').match(text, i)
    if not m:
        return -1
    i = m.end()
    while i < n and text[i] in '([' or text.startswith('->', i) or (i < n and text[i] == '.'):
        if text[i] in '([':
            j = match_paren(text, i)
            if j < 0:
                return -1
            i = j + 1
        else:
            i += 2 if text.startswith('->', i) else 1
            m = re.compile(r'[A-Za-z_]\w*').match(text, i)
            if not m:
                return -1
            i = m.end()
    return i


def simplify_casts(f):
    """(long)local_7c  ->  local_7c   (and the same for int, uint, ...)

    We keep the cast when the value is then shifted (>>), divided (/) or
    taken modulo (%), because there signed/unsigned really matters."""
    new = []
    for line in f.body:
        if '(' not in line:
            new.append(line)
            continue
        for _ in range(30):
            masked = code_only(line)
            done = True
            for m in _CAST.finditer(masked):
                if masked[:m.start()].rstrip().endswith('sizeof'):
                    continue
                end = _operand_end(line, m.end())
                if end < 0:
                    continue
                after = masked[end:].lstrip()
                if after.startswith('>>') or after.startswith('/') or after.startswith('%'):
                    continue
                before = masked[:m.start()].rstrip()
                after_c = masked[end:].lstrip()[:1]
                inner = line[m.end():end]
                if (inner.startswith('(') and match_paren(inner, 0) == len(inner) - 1 and
                        before[-1:] in ('(', ',', '[') and after_c in (')', ',', ']')):
                    inner = inner[1:-1]   # f((x + 1)) -> f(x + 1)
                line = line[:m.start()] + inner + line[end:]
                done = False
                break
            if done:
                break
        new.append(line)
    f.body = new


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------

_TYPE_RES = [(re.compile(r'\b' + a + r'\b'), b) for a, b in kb.TYPES]


def human_type_text(text):
    for pat, new in _TYPE_RES:
        if pat.search(text):
            text = sub_code(pat, new, text)
    return text


def rename_types(f):
    """undefined8 -> long, uint -> unsigned int, ..."""
    f.ghidra_ret_type = f.ret_type
    for v in f.all_vars():
        v.ctype = human_type_text(v.ctype)
    f.ret_type = human_type_text(f.ret_type)
    f.body = [human_type_text(l) for l in f.body]


def guess_return_type(f):
    """Ghidra says 'undefined8' when it only knows "8 bytes come back". If
    the function only ever returns plain numbers, a person would write int."""
    ghidra = getattr(f, 'ghidra_ret_type', '')
    returns = [l.strip() for l in f.body if l.strip().startswith('return')]
    literal = r"^return (-?\d+|-?0x[0-9a-fA-F]+|'.'|true|false);$"
    if f.name == 'main' and ghidra.startswith('undefined') or ghidra in ('undefined8', 'undefined4') and \
            returns and all(re.match(literal, r) for r in returns):
        f.ret_type = 'int'
    if f.ret_type in ('int', 'unsigned int'):
        # 0xffffffff in a 4-byte int is -1
        f.body = [re.sub(r'^(\s*return )0xffffffff;', r'\1-1;', l) for l in f.body]
