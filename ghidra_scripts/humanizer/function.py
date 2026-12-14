"""
Cutting Ghidra's output into functions, and putting it back together.

A function from Ghidra always looks like this:

    undefined8 main(int param_1,long param_2)      <- signature
                                                   <- (blank)
    {
      int iVar1;                                   <- declarations
      char local_78 [104];
                                                   <- (blank, two spaces)
      iVar1 = strcmp(local_78,"secret");           <- body
      ...
    }

We turn that into a Function object with `params`, `decls` and `body`, run
all the clean-up passes on it, then print it out again.
"""
from __future__ import print_function

import re

from .text import split_top

CALLING_CONVENTIONS = ('__cdecl', '__stdcall', '__fastcall', '__thiscall',
                       '__vectorcall', '__clrcall', 'WINAPI', 'APIENTRY', 'processEntry',
                       '__noreturn', 'noreturn')

DECL_RE = re.compile(
    r'^\s+((?:(?:const|unsigned|signed|struct|enum|union|volatile)\s+)*'
    r'[A-Za-z_]\w*(?:\s+(?:long|int|short|char))*\s*\**\s*)'
    r'([A-Za-z_]\w*)\s*((?:\[[^\]]*\]\s*)*);\s*$')

SIG_RE = re.compile(r'^(.*?)\b([A-Za-z_][\w:~]*)\s*\((.*)\)\s*$')


class Var(object):
    """A local variable or parameter."""

    def __init__(self, ctype, name, array=''):
        self.ctype = ctype.strip()   # e.g. 'char *', 'int'
        self.name = name             # e.g. 'local_78'
        self.array = array.replace(' ', '')  # e.g. '[104]'

    def render(self):
        t = self.ctype
        sep = '' if t.endswith('*') else ' '
        return t + sep + self.name + self.array

    @property
    def base_type(self):
        """'unsigned char *' -> 'unsigned char'"""
        return self.ctype.rstrip('* ').strip()

    @property
    def is_pointer(self):
        return self.ctype.endswith('*')

    def __repr__(self):
        return 'Var(%r)' % self.render()


class Function(object):

    def __init__(self, signature, lines, comments=None):
        self.comments = comments or []     # comment lines before the function
        self.notes = []                    # things to tell the reader
        self.renames = {}                  # old variable name -> new name
        self.ret_type = ''
        self.name = ''
        self.params = []
        self.varargs = False
        self.sig_raw = signature
        self.raw = '\n'.join(list(self.comments) + [signature, '{'] + list(lines) + ['}'])
        self.sig_parsed = False
        self._parse_signature(signature)
        self.decls = []
        self.body = []
        self._parse_body(lines)

    # -- parsing ---------------------------------------------------------
    def _parse_signature(self, sig):
        m = SIG_RE.match(sig.strip())
        if not m:
            return
        ret, name, params = m.group(1), m.group(2), m.group(3)
        for cc in CALLING_CONVENTIONS:
            ret = re.sub(r'\b' + cc + r'\b', '', ret)
        self.ret_type = ' '.join(ret.split())
        self.name = name
        params = params.strip()
        if params and params != 'void':
            for p in split_top(params):
                p = p.strip()
                if p == '...':
                    self.varargs = True
                    continue
                pm = re.match(r'^(.*?)([A-Za-z_]\w*)\s*((?:\[[^\]]*\])*)$', p)
                if not pm or not pm.group(1).strip():
                    return  # something odd (function pointer param?) - leave alone
                self.params.append(Var(pm.group(1), pm.group(2), pm.group(3)))
        self.sig_parsed = True

    def _parse_body(self, lines):
        # Declarations come first and end with an empty line.
        decls = []
        i = 0
        while i < len(lines):
            m = DECL_RE.match(lines[i])
            if not m or m.group(1).strip() in ('return', 'goto', 'else', 'case', 'break'):
                break
            decls.append(Var(m.group(1), m.group(2), m.group(3)))
            i += 1
        if decls and i < len(lines) and lines[i].strip() == '':
            self.decls = decls
            self.body = lines[i + 1:]
        else:
            self.body = lines[:]

    # -- helpers used by the passes ----------------------------------------
    def all_vars(self):
        return self.params + self.decls

    def find_var(self, name):
        for v in self.all_vars():
            if v.name == name:
                return v
        return None

    def note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    # -- printing ----------------------------------------------------------
    def signature(self):
        if not self.sig_parsed:
            return self.sig_raw.strip()
        params = [p.render() for p in self.params]
        if self.varargs:
            params.append('...')
        if not params:
            params = ['void']
        ret = self.ret_type + ' ' if self.ret_type else ''
        return '%s%s(%s)' % (ret, self.name, ', '.join(params))

    def render(self):
        out = []
        out.extend(self.comments)
        out.append(self.signature() + ' {')
        for d in self.decls:
            out.append('  ' + d.render() + ';')
        if self.decls and self.body and self.body[0].strip():
            out.append('')
        out.extend(self.body)
        out.append('}')
        return '\n'.join(line.rstrip() for line in out)


def split_program(text):
    """Split text into a list of pieces: plain strings (stuff outside any
    function, kept as-is) and Function objects."""
    lines = text.replace('\r\n', '\n').replace('\t', '    ').split('\n')
    pieces = []
    outside = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip() == '{':
            # The signature is the last non-blank line before the '{'.
            k = len(outside) - 1
            while k >= 0 and not outside[k].strip():
                k -= 1
            if k >= 0 and '(' in outside[k] and not outside[k].rstrip().endswith(';'):
                sig = outside[k]
                end = i + 1
                while end < len(lines) and lines[end].rstrip() != '}':
                    end += 1
                # Comments directly above the signature belong to the function.
                c = k - 1
                while c >= 0 and not outside[c].strip():
                    c -= 1
                start_c = c + 1
                while c >= 0 and outside[c].strip().startswith('/*') or \
                        (c >= 0 and outside[c].strip().startswith('//')):
                    start_c = c
                    c -= 1
                comments = [l for l in outside[start_c:k] if l.strip()]
                rest = outside[:start_c]
                if rest:
                    pieces.append('\n'.join(rest))
                pieces.append(Function(sig, lines[i + 1:end], comments))
                outside = []
                i = end + 1
                continue
        outside.append(line)
        i += 1
    if outside:
        pieces.append('\n'.join(outside))
    return pieces
