# Show the current function as readable, human-style C.
#
# Click inside any function (Listing or Decompile window) and run this.
# A window opens with the cleaned-up code; it is also printed to the console.
#
# @author ghidra-humanizer
# @category Humanizer
# @keybinding ctrl shift H
# @menupath Tools.Humanizer.Show readable code
# @toolbar
from __future__ import print_function

import sys

# --- load the humanizer package that sits next to this script --------------
_here = getSourceFile().getParentFile().getAbsolutePath()
if _here not in sys.path:
    sys.path.insert(0, _here)
for _name in [m for m in list(sys.modules) if m == 'humanizer' or m.startswith('humanizer.')]:
    del sys.modules[_name]   # always use the latest version of the files
import humanizer
from humanizer import ghidra_glue
# ----------------------------------------------------------------------------

func = getFunctionContaining(currentAddress) if currentAddress is not None else None
if func is None:
    popup('Click inside a function first, then run this script again.')
else:
    text, _ = ghidra_glue.decompile(currentProgram, func, monitor)
    options = humanizer.Options(resolve=ghidra_glue.make_resolver(currentProgram))
    readable = humanizer.humanize(text, options)
    print(readable)
    ghidra_glue.show_window('Readable: %s' % func.getName(), readable)
