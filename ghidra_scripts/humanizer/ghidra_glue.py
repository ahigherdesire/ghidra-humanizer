"""
The bits that talk to Ghidra. Everything else in this package is plain
Python and works outside Ghidra too.

Ghidra's Java classes are imported inside the functions, so importing this
file outside Ghidra doesn't crash.
"""
from __future__ import print_function

import re

# Functions the compiler adds to every program. Beginners can skip these.
BOILERPLATE = set('''
_start entry _init _fini _INIT_0 _FINI_0 frame_dummy register_tm_clones
deregister_tm_clones __do_global_dtors_aux __libc_csu_init __libc_csu_fini
_dl_relocate_static_pie __cxa_finalize __gmon_start__ _ITM_registerTMCloneTable
_ITM_deregisterTMCloneTable __stack_chk_fail __security_init_cookie
__security_check_cookie _guard_dispatch_icall __scrt_common_main_seh
__scrt_common_main __scrt_initialize_crt __scrt_acquire_startup_lock
__scrt_release_startup_lock pre_c_initialization post_pgo_initialization
pre_cpp_initialization __report_gsfailure __raise_securityfailure
_RTC_Initialize _RTC_Terminate mainCRTStartup WinMainCRTStartup __tmainCRTStartup
'''.split())


def decompile(program, func, monitor, timeout=60):
    """Return (C text, DecompileResults) for one function."""
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    iface = DecompInterface()
    try:
        iface.setOptions(DecompileOptions())
    except Exception:
        pass
    iface.openProgram(program)
    try:
        res = iface.decompileFunction(func, timeout, monitor)
        if res is None or not res.decompileCompleted():
            msg = res.getErrorMessage() if res is not None else 'unknown error'
            raise RuntimeError('Ghidra could not decompile %s: %s' % (func.getName(), msg))
        return res.getDecompiledFunction().getC(), res
    finally:
        iface.dispose()


def _c_literal(raw):
    out = []
    for ch in raw:
        o = ord(ch)
        if ch == '\n':
            out.append('\\n')
        elif ch == '\t':
            out.append('\\t')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif 32 <= o < 127:
            out.append(ch)
        else:
            out.append('\\x%02x' % o)
    return '"' + ''.join(out) + '"'


def make_resolver(program):
    """resolve('DAT_00102010') -> '"%d"' when that address holds text."""
    listing = program.getListing()
    memory = program.getMemory()
    space = program.getAddressFactory().getDefaultAddressSpace()

    def resolve(name):
        m = re.search(r'_([0-9a-fA-F]{4,})$', name)
        if not m:
            return None
        addr = space.getAddress(int(m.group(1), 16))
        data = listing.getDataAt(addr)
        if data is not None:
            try:
                if data.hasStringValue():
                    return _c_literal(u'%s' % data.getValue())
            except Exception:
                pass
            if data.isDefined():
                return None  # it's typed as something else (an int, a struct...)
        # Undefined bytes: accept them if they look like a normal C string.
        chars = []
        for i in range(512):
            b = memory.getByte(addr.add(i)) & 0xff
            if b == 0:
                break
            if not (32 <= b < 127 or b in (9, 10, 13)):
                return None
            chars.append(chr(b))
        else:
            return None
        if len(chars) < 2:
            return None
        return _c_literal(''.join(chars))

    return resolve


def find_main(program, monitor):
    """For stripped Linux programs: _start calls __libc_start_main(main, ...)."""
    fm = program.getFunctionManager()
    for f in fm.getFunctions(True):
        if f.getName() == 'main':
            return None
    for f in fm.getFunctions(True):
        if f.getName() in ('entry', '_start'):
            try:
                text, _ = decompile(program, f, monitor, 30)
            except Exception:
                return None
            m = re.search(r'__libc_start_main\(\s*(?:\([^)]*\))?\s*(FUN_[0-9a-fA-F]+)', text)
            if m:
                return m.group(1)
    return None


def apply_names(results, renames, monitor):
    """Push our variable names back into Ghidra, so its own Decompile window
    (and the Listing) show them too. Returns (renamed, failed) lists."""
    from ghidra.program.model.pcode import HighFunctionDBUtil
    from ghidra.program.model.symbol import SourceType

    hf = results.getHighFunction()
    done, failed = [], []
    if hf is None:
        return done, ['(no decompiler data)']
    symbols = []
    it = hf.getLocalSymbolMap().getSymbols()
    while it.hasNext():
        symbols.append(it.next())

    # Parameters have to be "committed" before they can be renamed.
    if any(s.isParameter() and s.getName() in renames for s in symbols):
        try:
            opt = HighFunctionDBUtil.ReturnCommitOption.NO_COMMIT
            HighFunctionDBUtil.commitParamsToDatabase(hf, True, opt, SourceType.USER_DEFINED)
        except Exception:
            try:
                HighFunctionDBUtil.commitParamsToDatabase(hf, True, SourceType.USER_DEFINED)
            except Exception:
                pass

    for sym in symbols:
        old = sym.getName()
        new = renames.get(old)
        if not new or new == old:
            continue
        try:
            HighFunctionDBUtil.updateDBVariable(sym, new, None, SourceType.USER_DEFINED)
            done.append('%s -> %s' % (old, new))
        except Exception as e:
            failed.append('%s (%s)' % (old, e))
    return done, failed


def show_window(title, text):
    """Open a simple read-only text window with the result."""
    from java.awt import Dimension, Font
    from javax.swing import JFrame, JScrollPane, JTextArea, WindowConstants

    area = JTextArea(text)
    area.setFont(Font('Monospaced', Font.PLAIN, 14))
    area.setEditable(False)
    area.setTabSize(4)
    area.setCaretPosition(0)
    frame = JFrame(title)
    frame.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE)
    frame.getContentPane().add(JScrollPane(area))
    frame.setSize(Dimension(950, 750))
    frame.setLocationRelativeTo(None)
    frame.setVisible(True)
    return frame
