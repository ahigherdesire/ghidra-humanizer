"""
Give variables real names.

Ghidra names variables after where they live (local_78 = "78 bytes into the
stack", iVar1 = "int variable #1"). We look at how each variable is *used*
and collect clues. Each clue has a score; the best-scoring name wins.

    clue                                              name        score
    -----------------------------------------------------------------
    parameter of main()                               argc/argv    10
    filled in right after printf("Password: ")        password      6
    loop counter: for (x = 0; ...; x++)               i / j / k     6
    printf("Score: %d", x)                            score         5
    x = strlen(...)                                   len           4
    strlen(x)                                         str           3
    Ghidra used a libc name like __stream             stream       2.5
    return x;                                         result        2
    nothing else: by type (char[64] -> buffer)        ...           1
"""
from __future__ import print_function

import re

from . import knowledge as kb
from .text import (C_KEYWORDS, block_end, call_args, find_calls, idents,
                   rename_word, strip_parens)

AUTO_NAME = re.compile(
    r'^(?:param_\d+|local_[0-9a-fA-F]+(?:_[0-9a-fA-F]+)?|local_res[0-9a-fA-F]+'
    r'|[a-z]{1,6}Var\d+|[a-z]{1,6}Stack_[0-9a-fA-F]+(?:_\d+)?|in_stack_[0-9a-fA-F]+'
    r'|__[a-z][a-z0-9_]*|_Arg[cv]|_Env|_[A-Z][A-Za-z]+)$')

LIBC_PARAM_NAMES = {
    '__s': 'str', '__s1': 'str1', '__s2': 'str2', '__stream': 'file', '__ptr': 'ptr',
    '__dest': 'dest', '__src': 'src', '__n': 'n', '__nptr': 'str', '__format': 'format',
    '__fd': 'fd', '__buf': 'buf', '__nbytes': 'size', '__size': 'size', '__nmemb': 'count',
    '__c': 'ch', '__status': 'status', '__command': 'command', '__name': 'name',
    '__file': 'path', '__filename': 'path', '__modes': 'mode', '__haystack': 'haystack',
    '__needle': 'needle', '__timer': 'timer', '__seed': 'seed', '__delim': 'delims',
    '__lineptr': 'line', '__addr': 'addr', '__len': 'len', '__path': 'path',
    '__oflag': 'flags', '__base': 'base', '__endptr': 'end', '__sig': 'signum',
    '_Argc': 'argc', '_Argv': 'argv', '_Env': 'envp',
    # Windows (MSVC) header names
    '_File': 'file', '_Str': 'str', '_Str1': 'str1', '_Str2': 'str2', '_Dst': 'dest',
    '_Src': 'src', '_Size': 'size', '_MaxCount': 'max_len', '_Format': 'format',
    '_Buf': 'buf', '_Buffer': 'buf', '_Memory': 'buf', '_Filename': 'path', '_Mode': 'mode',
    '_Val': 'value', '_Ch': 'ch', '_C': 'ch', '_Code': 'status', '_Count': 'count',
    '_Command': 'command', '_Seed': 'seed', '_Time': 'timer', '_SubStr': 'needle',
}

LOOP_LETTERS = ['i', 'j', 'k', 'm']
FORMAT_SPEC = re.compile(r'%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t|L)?([diouxXcsfFeEgGpn%])')


def _literal_text(arg):
    arg = arg.strip()
    if len(arg) >= 2 and arg.startswith('"') and arg.endswith('"'):
        return arg[1:-1]
    return None


def _var_in(arg):
    """'&local_14' -> 'local_14',  '(char *)local_78' -> 'local_78'."""
    a = arg.strip()
    while True:
        m = re.match(r'^\([\w\s\*]+\)\s*(.*)$', a)
        if not m:
            break
        a = m.group(1).strip()
    a = strip_parens(a)
    if a.startswith('&'):
        a = a[1:].strip()
    a = strip_parens(a)
    if re.match(r'^[A-Za-z_]\w*$', a):
        return a
    m = re.match(r'^([A-Za-z_]\w*)\s*\[\s*0\s*\]$', a)  # &local_78[0]
    if m:
        return m.group(1)
    return None


def clean_name(text):
    text = re.sub(r'[^A-Za-z0-9_]+', '_', text.strip()).strip('_').lower()
    if not text or text[0].isdigit():
        return None
    if len(text) > 20:
        text = text[:20].rstrip('_')
    return text


def name_from_prompt(prompt):
    """'Enter the password: ' -> 'password'.  'Welcome!' -> None"""
    text = prompt.replace('\\n', ' ').replace('\\t', ' ').strip()
    if not text:
        return None
    looks_like_prompt = text[-1] in ':?>=' or re.search(r'(?i)\b(enter|input|type|give)\b', text)
    if not looks_like_prompt:
        return None
    # Only look at the last sentence ("Welcome! Enter key:" -> "Enter key:")
    text = re.split(r'[.!]\s+', text)[-1]
    words = re.findall(r'[A-Za-z]+', text)
    for w in reversed(words):
        if w.lower() not in kb.PROMPT_STOPWORDS and len(w) >= 2:
            return clean_name(w)
    return None


class Clues(object):
    def __init__(self, candidates):
        self.candidates = set(candidates)
        self.scores = {}  # var -> {name: score}

    def add(self, var, name, score):
        if var not in self.candidates or not name:
            return
        name = clean_name(name)
        if not name:
            return
        d = self.scores.setdefault(var, {})
        d[name] = d.get(name, 0) + score

    def best(self, var):
        d = self.scores.get(var)
        if not d:
            return None, 0
        name = sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        return name


def _type_fallback(var, is_param, index):
    t = var.ctype.replace(' ', '')
    base = var.base_type
    if var.array:
        if base in ('char', 'unsignedchar', 'signedchar', 'unsigned char', 'signed char'):
            return 'buffer'
        return 'values'
    if t in ('char*', 'unsignedchar*', 'constchar*', 'char*const'):
        return 'str'
    if t == 'FILE*':
        return 'file'
    if t.startswith('code*') or t == 'code':
        return 'func'
    if is_param:
        return 'arg%d' % index
    if t.endswith('**'):
        return 'ptrs'
    if t.endswith('*'):
        return 'ptr'
    if t == 'char':
        return 'ch'
    if t == 'bool':
        return 'flag'
    if t in ('float', 'double', 'longdouble'):
        return 'value'
    return 'value'


def collect_clues(f):
    candidates = [v.name for v in f.all_vars() if AUTO_NAME.match(v.name)]
    clues = Clues(candidates)
    body = f.body

    for old, new in getattr(f, 'forced_names', {}).items():
        clues.add(old, new, 10)

    for name in candidates:
        if name in LIBC_PARAM_NAMES:
            clues.add(name, LIBC_PARAM_NAMES[name], 2.5)
        elif name.startswith('_'):
            clues.add(name, name.strip('_'), 2.5)

    last_prompt = None
    last_prompt_line = -10
    for li, line in enumerate(body):
        s = line.strip()

        # x = func(...)
        m = re.match(r'^(?:[A-Za-z_][\w ]*[\s*]+)?([A-Za-z_]\w*) = (?:\([\w\s\*]+\))?([A-Za-z_]\w*)\(', s)
        if m:
            var, func = m.group(1), m.group(2)
            info = kb.LIBRARY.get(func)
            if info and info[0]:
                clues.add(var, info[0], 4)
            lit = re.match(r'^getenv\("(\w+)"\)', s[s.index(func):])
            if lit:
                clues.add(var, lit.group(1).lower(), 4.5)   # getenv("HOME") -> home
            elif func.startswith('FUN_') or func not in kb.LIBRARY:
                clues.add(var, 'result', 1.5)

        for func, _, open_i, close_i in find_calls(line):
            args = call_args(line, open_i, close_i)
            info = kb.LIBRARY.get(func)
            if info:
                for k, a in enumerate(args):
                    v = _var_in(a)
                    if v and k < len(info[1]):
                        clues.add(v, info[1][k], 3)

            # printf("Score: %d", x)  -> score
            if func in kb.PRINTF_LIKE and len(args) > kb.PRINTF_LIKE[func]:
                fi = kb.PRINTF_LIKE[func]
                fmt = _literal_text(args[fi])
                if fmt:
                    k = 0
                    last_end = 0
                    for spec in FORMAT_SPEC.finditer(fmt):
                        if spec.group(1) == '%':
                            continue
                        before = fmt[last_end:spec.start()]
                        last_end = spec.end()
                        lab = re.search(r'([A-Za-z][A-Za-z_]*)\s*[:=]\s*$', before)
                        ai = fi + 1 + k
                        k += 1
                        if lab and ai < len(args):
                            v = _var_in(args[ai])
                            if v:
                                clues.add(v, lab.group(1), 5)

            # remember the last prompt we printed
            if func in kb.OUTPUT_FUNCS:
                for a in args:
                    t = _literal_text(a)
                    if t:
                        last_prompt = name_from_prompt(t)
                        last_prompt_line = li

            # scanf("%d", &x)  /  fgets(buf, ...)  right after a prompt
            targets = []
            if func in kb.SCANF_LIKE and len(args) > kb.SCANF_LIKE[func]:
                fi = kb.SCANF_LIKE[func]
                fmt = _literal_text(args[fi]) or ''
                specs = [sp.group(1) for sp in FORMAT_SPEC.finditer(fmt) if sp.group(1) != '%']
                for k, a in enumerate(args[fi + 1:]):
                    v = _var_in(a)
                    if not v:
                        continue
                    targets.append(v)
                    spec = specs[k] if k < len(specs) else ''
                    guess = {'d': 'number', 'i': 'number', 'u': 'number', 'x': 'number',
                             's': 'input', 'c': 'choice', 'f': 'value', 'g': 'value',
                             'e': 'value', 'l': 'number'}.get(spec)
                    if guess:
                        clues.add(v, guess, 2)
            elif func in kb.INPUT_FUNCS and len(args) > kb.INPUT_FUNCS[func]:
                v = _var_in(args[kb.INPUT_FUNCS[func]])
                if v:
                    targets.append(v)
                    clues.add(v, 'input', 2)
            if targets and last_prompt and li - last_prompt_line <= 3:
                for v in targets[:1]:
                    clues.add(v, last_prompt, 6)

        # return x;
        m = re.match(r'^return ([A-Za-z_]\w*);$', s)
        if m:
            clues.add(m.group(1), 'result', 2)

    # Loop counters: i for the outer loop, j inside it, then k ...
    for li, line in enumerate(body):
        s = line.strip()
        m = re.match(r'^for \((?:[\w ]+ )?([A-Za-z_]\w*) = [^;]*;[^;]*;\s*(\w+)\s*(?:\+\+|--|\+=|-=)', s)
        if not m or m.group(1) != m.group(2):
            continue
        depth = 0
        for lj in range(li):
            sj = body[lj].strip()
            if sj.startswith('for (') and sj.endswith('{') and block_end(body, lj) > li:
                depth += 1
        clues.add(m.group(1), LOOP_LETTERS[min(depth, len(LOOP_LETTERS) - 1)], 6)
        clues.loop_vars = getattr(clues, 'loop_vars', set()) | set([m.group(1)])

    # How a variable is used says something about what it is:
    #   for (...; i < X; ...)   -> X is a count
    #   X[i]                    -> X is a list of values
    for line in body:
        s = line.strip()
        m = re.match(r'^for \([^;]*;\s*\w+ (?:<|<=) ([A-Za-z_]\w*);', s)
        if m:
            clues.add(m.group(1), 'count', 2)
        for m in re.finditer(r'\b([A-Za-z_]\w*)\[', line):
            v = f.find_var(m.group(1))
            if v is not None and v.is_pointer and v.base_type not in ('char', 'unsigned char'):
                clues.add(m.group(1), 'values', 1.5)

    for i, p in enumerate(f.params):
        clues.add(p.name, _type_fallback(p, True, i + 1), 1)
    for v in f.decls:
        clues.add(v.name, _type_fallback(v, False, 0), 1)
    return clues


def rename_variables(f):
    clues = collect_clues(f)
    # Names we must not clash with: everything already in the function that
    # we are not renaming (globals, functions, kept variables) + C keywords.
    taken = set(C_KEYWORDS) | set(kb.LIBRARY)
    for line in [f.signature()] + [d.render() for d in f.decls] + f.body:
        for w in idents(line):
            if w not in clues.candidates:
                taken.add(w)
    taken.add(f.name)

    order = sorted(clues.candidates, key=lambda v: (-clues.best(v)[1], v))
    renames = {}
    loop_vars = getattr(clues, 'loop_vars', set())
    for var in order:
        name, score = clues.best(var)
        if not name:
            continue
        options = [name]
        if var in loop_vars and name in LOOP_LETTERS:
            options += [l for l in LOOP_LETTERS if l != name]
        options += ['%s%d' % (name, n) for n in range(2, 50)]
        for opt in options:
            if opt not in taken:
                renames[var] = opt
                taken.add(opt)
                break

    for old, new in renames.items():
        for v in f.all_vars():
            if v.name == old:
                v.name = new
    # Rename longest names first so local_1 never touches local_10.
    for old in sorted(renames, key=len, reverse=True):
        new = renames[old]
        f.body = [rename_word(l, old, new) for l in f.body]
    f.renames.update(renames)
