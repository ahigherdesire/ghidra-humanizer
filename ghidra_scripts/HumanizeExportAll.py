# Save the whole program as one readable .c file.
#
# Every function is decompiled, cleaned up, and written to a file you pick.
# Compiler boilerplate (_start, frame_dummy, ...) is skipped unless you say
# otherwise.
#
# @author ghidra-humanizer
# @category Humanizer
# @menupath Tools.Humanizer.Export readable program
# @toolbar
from __future__ import print_function

import io
import re
import sys

# --- load the humanizer package that sits next to this script --------------
_here = getSourceFile().getParentFile().getAbsolutePath()
if _here not in sys.path:
    sys.path.insert(0, _here)
for _name in [m for m in list(sys.modules) if m == 'humanizer' or m.startswith('humanizer.')]:
    del sys.modules[_name]
import humanizer
from humanizer import ghidra_glue
# ----------------------------------------------------------------------------

out_file = askFile('Save readable C code as...', 'Save')
skip_boring = askYesNo('Humanizer', 'Skip compiler boilerplate functions\n'
                       '(_start, frame_dummy, __libc_csu_init, ...)?\n\n'
                       'Say Yes if you just want the code the programmer wrote.')

main_name = ghidra_glue.find_main(currentProgram, monitor)
fm = currentProgram.getFunctionManager()
funcs = [f for f in fm.getFunctions(True) if not f.isThunk() and not f.isExternal()]
monitor.initialize(len(funcs))
monitor.setMessage('Decompiling...')

pieces = []
failed = []
for f in funcs:
    if monitor.isCancelled():
        break
    monitor.incrementProgress(1)
    name = f.getName()
    if skip_boring and (name in ghidra_glue.BOILERPLATE or
                        (f.getBody().getNumAddresses() < 12 and name.startswith('_'))):
        continue
    try:
        text, _ = ghidra_glue.decompile(currentProgram, f, monitor)
    except Exception as e:
        failed.append('%s: %s' % (name, e))
        continue
    if main_name:
        text = re.sub(r'\b' + main_name + r'\b', 'main', text)
    pieces.append(text)

monitor.setMessage('Cleaning up...')
options = humanizer.Options(resolve=ghidra_glue.make_resolver(currentProgram))
readable = humanizer.humanize('\n\n'.join(pieces), options)

header = ('// Readable version of %s, made by ghidra-humanizer.\n'
          '// This is a best guess at the original code - names and types are guesses,\n'
          '// so double-check anything important against Ghidra.\n\n'
          % currentProgram.getName())
with io.open(out_file.getAbsolutePath(), 'w', encoding='utf-8') as fh:
    fh.write(u'%s' % header + readable)

print('Wrote %d functions to %s' % (len(pieces), out_file.getAbsolutePath()))
if main_name:
    print('(%s is main - found through __libc_start_main)' % main_name)
for line in failed:
    print('Skipped ' + line)
