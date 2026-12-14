"""
humanizer - turn Ghidra's decompiler output into code that reads like a
person wrote it.

    import humanizer
    print(humanizer.humanize(ghidra_c_text))

Works on one function (what you see in Ghidra's Decompile window) or on a
whole file (File > Export Program > C/C++).

Each step is a small function in one of these files - read them in order:

    function.py    cut the text into functions, and print them again
    cleanup.py     delete compiler junk (stack canaries, __printf_chk, casts)
    structure.py   fix the shape (x++, for loops, else if, declarations)
    names.py       give variables real names
    explain.py     add beginner comments and tidy the formatting
"""
from __future__ import print_function

import re

from . import cleanup, explain, names, structure
from .function import Function, split_program

__all__ = ['humanize', 'humanize_function', 'Options']

# Ghidra's own typedefs at the top of an exported .c file. After we rename
# the types these would read "typedef unsigned char char;", so drop them.
_GHIDRA_TYPEDEF = re.compile(
    r'^typedef\s+[\w\s]+\s+(undefined\d*|byte|dword|qword|word|uchar|uint|ulong|ushort|'
    r'longlong|ulonglong|sbyte|float10|wchar16|wchar32|ImageBaseOffset32|string|pointer)\s*;\s*$')


class Options(object):
    """Turn individual steps on or off."""

    def __init__(self, explain=True, rename=True, header=True, resolve=None):
        self.explain = explain    # add "// strlen(): counts ..." comments
        self.rename = rename      # rename local_10 -> something readable
        self.header = header      # summary comment above each function
        # resolve("DAT_00102010") -> '"%d"' or None. The Ghidra script
        # passes one in so hidden strings show up in the code.
        self.resolve = resolve


def humanize_function(f, options=None):
    """Run every pass on one Function object, in order."""
    o = options or Options()

    # 1. delete stuff the compiler added
    cleanup.drop_warnings(f)
    cleanup.resolve_globals(f, o.resolve)
    cleanup.remove_stack_canary(f)
    cleanup.unwrap_chk_calls(f)
    cleanup.fix_main(f)
    cleanup.null_pointers(f)
    cleanup.bool_compares(f)
    cleanup.pointer_indexing(f)
    cleanup.ghidra_helpers(f)
    cleanup.simplify_casts(f)
    cleanup.rename_types(f)

    # 2. fix the shape
    structure.inline_temps(f)
    structure.early_returns(f)
    structure.drop_else_after_return(f)
    structure.compound_assign(f)
    structure.loops(f)
    structure.else_if(f)
    structure.tidy_conditions(f)

    # 3. names
    structure.remove_unused(f)
    cleanup.guess_return_type(f)
    if o.rename:
        names.rename_variables(f)
    structure.declarations(f)
    cleanup.char_literals(f)

    # 4. explain + tidy
    cleanup.note_leftovers(f)
    explain.format_lines(f)
    if o.explain:
        explain.explain_calls(f)
    if o.header:
        explain.header_comment(f)
    return f


def _clean_outside(text):
    lines = []
    for line in text.split('\n'):
        if _GHIDRA_TYPEDEF.match(line):
            continue
        if line.strip().startswith('/* WARNING'):
            continue
        lines.append(cleanup.human_type_text(line))
    return '\n'.join(lines)


def humanize(text, options=None):
    """Humanize decompiled C (one function or a whole exported file)."""
    return humanize_ex(text, options)[0]


def humanize_ex(text, options=None):
    """Like humanize(), but also returns {function name: {old: new}} so the
    Ghidra script can apply the new variable names inside Ghidra too."""
    # If this is a whole program, the entry point tells us which function is
    # main:  __libc_start_main(FUN_00101189, ...)
    m = re.search(r'__libc_start_main\(\s*(?:\([^)]*\))?\s*(FUN_[0-9a-fA-F]+)\s*,', text)
    if m and not re.search(r'\bmain\s*\(', text):
        text = re.sub(r'\b' + m.group(1) + r'\b', 'main', text)

    pieces = split_program(text)
    out = []
    renames = {}
    for p in pieces:
        if isinstance(p, Function):
            try:
                humanize_function(p, options)
                out.append(p.render())
                renames[p.name] = dict(p.renames)
            except Exception as e:  # never lose a function because of a bug in here
                out.append('// (humanizer could not clean up this function: %s)\n%s' % (e, p.raw))
        else:
            cleaned = _clean_outside(p).strip('\n')
            if cleaned.strip():
                out.append(cleaned)
    result = '\n\n'.join(out).strip('\n') + '\n'
    result = re.sub(r'\n{3,}', '\n\n', result)
    return result, renames
