# Rename the variables of the current function inside Ghidra itself.
#
# Uses the same names as "Show readable code" (password, i, count, ...), so
# Ghidra's own Decompile window becomes easier to read too. You can undo it
# with Ctrl+Z like any other change.
#
# @author ghidra-humanizer
# @category Humanizer
# @keybinding ctrl shift R
# @menupath Tools.Humanizer.Rename variables in Ghidra
# @toolbar
from __future__ import print_function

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

func = getFunctionContaining(currentAddress) if currentAddress is not None else None
if func is None:
    popup('Click inside a function first, then run this script again.')
else:
    text, results = ghidra_glue.decompile(currentProgram, func, monitor)
    _, renames = humanizer.humanize_ex(text)
    # The text holds just this function; take the renames made for it.
    mapping = renames.get(func.getName())
    if mapping is None:
        mapping = list(renames.values())[0] if len(renames) == 1 else {}
    if not mapping:
        popup('Nothing to rename in %s - it already has good names.' % func.getName())
    else:
        done, failed = ghidra_glue.apply_names(results, mapping, monitor)
        print('Renamed in %s:' % func.getName())
        for line in done:
            print('  ' + line)
        if failed:
            print('Could not rename:')
            for line in failed:
                print('  ' + line)
        print('(Ctrl+Z undoes this.)')
