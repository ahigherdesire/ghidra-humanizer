#!/usr/bin/env python3
"""
Humanize Ghidra output from the command line.

    python3 humanize.py decompiled.c                 # print the result
    python3 humanize.py decompiled.c -o readable.c   # save it to a file
    pbpaste | python3 humanize.py                    # read from the clipboard (macOS)

Copy a function out of Ghidra's Decompile window (or use File > Export
Program > C/C++ for the whole thing), and run it through this.
"""
from __future__ import print_function

import argparse
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'ghidra_scripts'))

import humanizer  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description='Make Ghidra decompiler output look human-written.')
    ap.add_argument('file', nargs='?', help='a .c file from Ghidra (default: read from stdin)')
    ap.add_argument('-o', '--output', help='write the result here instead of printing it')
    ap.add_argument('--no-explain', action='store_true', help="don't add beginner comments")
    ap.add_argument('--no-header', action='store_true', help="don't add the summary above each function")
    ap.add_argument('--no-rename', action='store_true', help='keep Ghidra\'s variable names')
    args = ap.parse_args()

    if args.file:
        with io.open(args.file, encoding='utf-8', errors='replace') as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()

    opts = humanizer.Options(explain=not args.no_explain, header=not args.no_header,
                             rename=not args.no_rename)
    result = humanizer.humanize(text, opts)

    if args.output:
        with io.open(args.output, 'w', encoding='utf-8') as fh:
            fh.write(result)
        print('wrote', args.output)
    else:
        sys.stdout.write(result)


if __name__ == '__main__':
    main()
