"""
What we know about common library functions.

For each function:
    returns  - a good name for a variable that stores its result (or None)
    args     - good names for the variables passed in, by position
    explain  - one plain-English sentence for the beginner comments

Adding your own is easy: copy a line and change it.
"""
from __future__ import print_function

# name: (returns, [arg names], explanation)
LIBRARY = {
    # --- printing -----------------------------------------------------------
    'printf':   (None, ['format'], 'prints text to the screen (%d, %s, ... get filled in with the values after it)'),
    'puts':     (None, ['text'], 'prints a line of text to the screen'),
    'putchar':  (None, ['ch'], 'prints a single character'),
    'fprintf':  (None, ['file', 'format'], 'like printf, but writes to a file (or stderr) instead'),
    'fputs':    (None, ['text', 'file'], 'writes text to a file'),
    'fputc':    (None, ['ch', 'file'], 'writes one character to a file'),
    'sprintf':  (None, ['dest', 'format'], 'like printf, but writes the text into a string instead of the screen'),
    'snprintf': (None, ['dest', 'max_len', 'format'], 'like sprintf, but never writes more than max_len characters'),
    'perror':   (None, ['message'], 'prints an error message describing what went wrong'),

    # --- reading input ------------------------------------------------------
    'scanf':    ('count', ['format'], 'reads input typed by the user into the variables after the format'),
    'fscanf':   ('count', ['file', 'format'], 'like scanf, but reads from a file'),
    'sscanf':   ('count', ['str', 'format'], 'like scanf, but reads from a string'),
    'fgets':    ('line', ['line', 'max_len', 'file'], 'reads one line of text (from a file or stdin = the keyboard)'),
    'gets':     ('line', ['line'], 'reads one line from the keyboard (unsafe: no length limit!)'),
    'getchar':  ('ch', [], 'reads one character from the keyboard'),
    'getc':     ('ch', ['file'], 'reads one character from a file'),
    'fgetc':    ('ch', ['file'], 'reads one character from a file'),
    'getline':  ('len', ['line', 'size', 'file'], 'reads a whole line, growing the buffer if needed'),

    # --- strings ------------------------------------------------------------
    'strlen':   ('len', ['str'], 'counts how many characters are in a string'),
    'strcmp':   ('cmp', ['str1', 'str2'], 'compares two strings - gives back 0 if they are the same'),
    'strncmp':  ('cmp', ['str1', 'str2', 'n'], 'compares the first n characters of two strings - 0 means they match'),
    'strcasecmp': ('cmp', ['str1', 'str2'], 'compares two strings ignoring upper/lower case - 0 means equal'),
    'strcpy':   (None, ['dest', 'src'], 'copies the string src into dest'),
    'strncpy':  (None, ['dest', 'src', 'n'], 'copies at most n characters from src into dest'),
    'strcat':   (None, ['dest', 'src'], 'adds the string src onto the end of dest'),
    'strncat':  (None, ['dest', 'src', 'n'], 'adds at most n characters of src onto the end of dest'),
    'strchr':   ('found', ['str', 'ch'], 'finds the first place a character appears in a string (NULL if not found)'),
    'strrchr':  ('found', ['str', 'ch'], 'finds the last place a character appears in a string (NULL if not found)'),
    'strstr':   ('found', ['haystack', 'needle'], 'finds one string inside another (NULL if not found)'),
    'strcspn':  ('pos', ['str', 'reject'], 'counts characters until one from reject shows up - strcspn(s, "\\n") finds the newline'),
    'strspn':   ('pos', ['str', 'accept'], 'counts how many characters at the start are all in accept'),
    'strdup':   ('copy', ['str'], 'makes a new copy of a string on the heap'),
    'strtok':   ('token', ['str', 'delims'], 'splits a string into pieces separated by delims'),
    'strtol':   ('number', ['str', 'end', 'base'], 'turns text like "123" into a number'),
    'strtoul':  ('number', ['str', 'end', 'base'], 'turns text like "123" into an unsigned number'),
    'atoi':     ('number', ['str'], 'turns text like "123" into the number 123'),
    'atol':     ('number', ['str'], 'turns text like "123" into the number 123'),
    'atof':     ('number', ['str'], 'turns text like "1.5" into the number 1.5'),
    'toupper':  ('upper', ['ch'], 'turns a letter into UPPERCASE'),
    'tolower':  ('lower', ['ch'], 'turns a letter into lowercase'),
    'isdigit':  (None, ['ch'], 'checks if a character is 0-9'),
    'isalpha':  (None, ['ch'], 'checks if a character is a letter'),
    'isspace':  (None, ['ch'], 'checks if a character is a space, tab or newline'),

    # --- memory -------------------------------------------------------------
    'malloc':   ('buf', ['size'], 'reserves a block of memory (size bytes) and gives back a pointer to it'),
    'calloc':   ('buf', ['count', 'size'], 'reserves memory for count items and fills it with zeros'),
    'realloc':  ('buf', ['buf', 'size'], 'grows or shrinks a block of memory from malloc'),
    'free':     (None, ['buf'], 'gives memory from malloc back to the system'),
    'memset':   (None, ['buf', 'value', 'size'], 'fills size bytes of memory with the same value'),
    'memcpy':   (None, ['dest', 'src', 'size'], 'copies size bytes from src to dest'),
    'memmove':  (None, ['dest', 'src', 'size'], 'copies size bytes from src to dest (safe if they overlap)'),
    'memcmp':   ('cmp', ['buf1', 'buf2', 'size'], 'compares two blocks of memory - 0 means they are the same'),
    'mmap':     ('mem', ['addr', 'size', 'prot', 'flags', 'fd', 'offset'], 'maps memory (or a file) into the program'),
    'mprotect': (None, ['addr', 'size', 'prot'], 'changes whether memory can be read/written/executed'),

    # --- files --------------------------------------------------------------
    'fopen':    ('file', ['path', 'mode'], 'opens a file ("r" = read, "w" = write) - NULL means it failed'),
    'fclose':   (None, ['file'], 'closes a file opened with fopen'),
    'fread':    ('bytes_read', ['buf', 'size', 'count', 'file'], 'reads data from a file into buf'),
    'fwrite':   ('written', ['buf', 'size', 'count', 'file'], 'writes data from buf into a file'),
    'fseek':    (None, ['file', 'offset', 'whence'], 'jumps to a position in a file'),
    'ftell':    ('pos', ['file'], 'tells you the current position in a file'),
    'fflush':   (None, ['file'], 'makes sure everything written so far actually gets sent out'),
    'setvbuf':  (None, ['file', 'buf', 'mode', 'size'], 'changes how a file/stdout is buffered (CTF programs do this so output shows up right away)'),
    'setbuf':   (None, ['file', 'buf'], 'changes how a file/stdout is buffered'),
    'open':     ('fd', ['path', 'flags'], 'opens a file and gives back a number (file descriptor) for it, -1 on error'),
    'close':    (None, ['fd'], 'closes a file descriptor'),
    'read':     ('bytes_read', ['fd', 'buf', 'size'], 'reads up to size bytes into buf (fd 0 = the keyboard)'),
    'write':    ('written', ['fd', 'buf', 'size'], 'writes size bytes from buf (fd 1 = the screen)'),
    'unlink':   (None, ['path'], 'deletes a file'),

    # --- program / OS -------------------------------------------------------
    'exit':     (None, ['status'], 'ends the program right away'),
    '_exit':    (None, ['status'], 'ends the program right away'),
    'abort':    (None, [], 'crashes the program on purpose'),
    'system':   ('status', ['command'], 'runs a shell command'),
    'execve':   (None, ['path', 'argv', 'envp'], 'replaces this program with another program'),
    'getenv':   ('value', ['name'], 'reads an environment variable'),
    'fork':     ('pid', [], 'makes a copy of the running program (0 = you are the copy)'),
    'getpid':   ('pid', [], 'gets this program\'s process id'),
    'sleep':    (None, ['seconds'], 'pauses for some seconds'),
    'usleep':   (None, ['microseconds'], 'pauses for some microseconds'),
    'alarm':    (None, ['seconds'], 'kills the program after some seconds (common in CTF challenges)'),
    'signal':   (None, ['signum', 'handler'], 'sets a function to run when a signal arrives'),
    'ptrace':   ('ret', ['request', 'pid', 'addr', 'data'], 'debugger API - often used to detect if a debugger is attached'),
    'time':     ('now', ['out'], 'gets the current time (seconds since 1970)'),
    'srand':    (None, ['seed'], 'sets the starting point for rand()'),
    'rand':     ('random_num', [], 'gives a pseudo-random number'),
    'random':   ('random_num', [], 'gives a pseudo-random number'),
    'abs':      (None, ['n'], 'absolute value (turns -5 into 5)'),
    'sqrt':     ('root', ['x'], 'square root'),
    'pow':      ('power', ['base', 'exp'], 'base to the power of exp'),
    'qsort':    (None, ['items', 'count', 'size', 'compare'], 'sorts an array using a compare function'),

    # --- network ------------------------------------------------------------
    'socket':   ('sock', ['domain', 'type', 'protocol'], 'creates a network socket'),
    'connect':  (None, ['sock', 'addr', 'addr_len'], 'connects a socket to a server'),
    'bind':     (None, ['sock', 'addr', 'addr_len'], 'attaches a socket to an address/port'),
    'listen':   (None, ['sock', 'backlog'], 'starts waiting for connections'),
    'accept':   ('client', ['sock', 'addr', 'addr_len'], 'waits for someone to connect and gives back their socket'),
    'send':     ('sent', ['sock', 'buf', 'size', 'flags'], 'sends data over a socket'),
    'recv':     ('received', ['sock', 'buf', 'size', 'flags'], 'receives data from a socket'),
    'htons':    ('port', ['port'], 'converts a port number to network byte order'),
    'inet_addr': ('ip', ['ip_text'], 'turns "127.0.0.1" into a number'),

    # --- Windows ------------------------------------------------------------
    'MessageBoxA':        (None, ['window', 'text', 'title', 'type'], 'shows a pop-up message box'),
    'MessageBoxW':        (None, ['window', 'text', 'title', 'type'], 'shows a pop-up message box'),
    'CreateFileA':        ('file', ['path'], 'opens or creates a file'),
    'CreateFileW':        ('file', ['path'], 'opens or creates a file'),
    'ReadFile':           (None, ['file', 'buf', 'size', 'bytes_read'], 'reads from a file'),
    'WriteFile':          (None, ['file', 'buf', 'size', 'written'], 'writes to a file'),
    'CloseHandle':        (None, ['handle'], 'closes a Windows handle'),
    'GetProcAddress':     ('func', ['module', 'func_name'], 'looks up a function inside a DLL by name'),
    'LoadLibraryA':       ('module', ['dll_name'], 'loads a DLL'),
    'LoadLibraryW':       ('module', ['dll_name'], 'loads a DLL'),
    'GetModuleHandleA':   ('module', ['dll_name'], 'gets a handle to an already loaded DLL'),
    'GetModuleHandleW':   ('module', ['dll_name'], 'gets a handle to an already loaded DLL'),
    'VirtualAlloc':       ('mem', ['addr', 'size', 'type', 'protect'], 'reserves memory (like malloc, but lower level)'),
    'VirtualProtect':     (None, ['addr', 'size', 'protect', 'old_protect'], 'changes memory permissions'),
    'IsDebuggerPresent':  ('debugger_found', [], 'checks if a debugger is attached (anti-debugging trick)'),
    'GetLastError':       ('error', [], 'gets the error code of the last thing that failed'),
    'Sleep':              (None, ['milliseconds'], 'pauses for some milliseconds'),
    'ExitProcess':        (None, ['status'], 'ends the program'),
    'GetTickCount':       ('ticks', [], 'milliseconds since the computer started'),
}

# Hardened / compiler-generated versions of normal functions, and how to turn
# them back into the version a person would have typed.
#   name: (normal name, indexes of the arguments to keep)
CHK_WRAPPERS = {
    '__printf_chk':   ('printf', lambda a: a[1:]),
    '__fprintf_chk':  ('fprintf', lambda a: a[:1] + a[2:]),
    '__sprintf_chk':  ('sprintf', lambda a: a[:1] + a[3:]),
    '__snprintf_chk': ('snprintf', lambda a: a[:2] + a[4:]),
    '__vprintf_chk':  ('vprintf', lambda a: a[1:]),
    '__memcpy_chk':   ('memcpy', lambda a: a[:3]),
    '__memmove_chk':  ('memmove', lambda a: a[:3]),
    '__memset_chk':   ('memset', lambda a: a[:3]),
    '__strcpy_chk':   ('strcpy', lambda a: a[:2]),
    '__strncpy_chk':  ('strncpy', lambda a: a[:3]),
    '__strcat_chk':   ('strcat', lambda a: a[:2]),
    '__strncat_chk':  ('strncat', lambda a: a[:3]),
    '__read_chk':     ('read', lambda a: a[:3]),
    '__recv_chk':     ('recv', lambda a: a[:3] + a[4:]),
    '__fgets_chk':    ('fgets', lambda a: [a[0], a[2], a[3]] if len(a) == 4 else a),
    '__isoc99_scanf':  ('scanf', lambda a: a),
    '__isoc99_fscanf': ('fscanf', lambda a: a),
    '__isoc99_sscanf': ('sscanf', lambda a: a),
    '__isoc23_strtol': ('strtol', lambda a: a),
    '__isoc23_strtoul': ('strtoul', lambda a: a),
    '__isoc23_scanf':  ('scanf', lambda a: a),
    '__isoc23_sscanf': ('sscanf', lambda a: a),
}

# printf-like functions: (index of the format argument)
PRINTF_LIKE = {'printf': 0, 'fprintf': 1, 'sprintf': 1, 'snprintf': 2, 'dprintf': 1}
SCANF_LIKE = {'scanf': 0, 'fscanf': 1, 'sscanf': 1}
INPUT_FUNCS = {
    # function: index of the argument that receives the user's input
    'fgets': 0, 'gets': 0, 'read': 1, 'getline': 0, 'recv': 1, 'fread': 0,
}
OUTPUT_FUNCS = ('printf', 'puts', 'fputs', 'write', 'fprintf')

# Ghidra's made-up type names -> the names people actually use.
TYPES = [
    ('undefined1', 'char'),
    ('undefined2', 'short'),
    ('undefined4', 'int'),
    ('undefined8', 'long'),
    ('undefined', 'char'),
    ('ulonglong', 'unsigned long long'),
    ('longlong', 'long long'),
    ('ulong', 'unsigned long'),
    ('uint', 'unsigned int'),
    ('ushort', 'unsigned short'),
    ('uchar', 'unsigned char'),
    ('byte', 'unsigned char'),
    ('sbyte', 'signed char'),
    ('dword', 'unsigned int'),
    ('qword', 'unsigned long'),
    ('float10', 'long double'),
    ('wchar16', 'wchar_t'),
    ('wchar32', 'wchar_t'),
]

# How many bytes each (Ghidra) type takes. Used to turn pointer maths back
# into normal array indexing.
SIZES = {
    'char': 1, 'byte': 1, 'uchar': 1, 'undefined': 1, 'undefined1': 1, 'bool': 1, 'sbyte': 1,
    'short': 2, 'ushort': 2, 'undefined2': 2, 'word': 2,
    'int': 4, 'uint': 4, 'undefined4': 4, 'float': 4, 'dword': 4,
    'long': 8, 'ulong': 8, 'undefined8': 8, 'double': 8, 'longlong': 8,
    'ulonglong': 8, 'qword': 8,
}

INTEGER_TYPES = set([
    'char', 'byte', 'uchar', 'sbyte', 'short', 'ushort', 'int', 'uint', 'long',
    'ulong', 'longlong', 'ulonglong', 'undefined', 'undefined1', 'undefined2',
    'undefined4', 'undefined8', 'bool', 'word', 'dword', 'qword',
])

# Words that are never a good variable name when pulled out of a prompt
# like "Please enter your password: ".
PROMPT_STOPWORDS = set('''
a an the your you my me please enter input type give now here is are what
whats which to of for and or in on it this that again try new value s d
'''.split())

# Short notes for the scary-looking helpers Ghidra invents.
GHIDRA_HELPERS = {
    'CONCAT': 'CONCATxy(a, b) glues two values together into one bigger number (a becomes the high part)',
    'SUB': 'SUBxy(v, n) takes y bytes out of v, starting n bytes in',
    'ZEXT': 'ZEXTxy(v) just makes v bigger, filling with zeros',
    'SEXT': 'SEXTxy(v) just makes v bigger, keeping the +/- sign',
    'CARRY': 'CARRYx(a, b) is 1 if a + b overflows',
    'SCARRY': 'SCARRYx(a, b) is 1 if a + b overflows as signed numbers',
    'SBORROW': 'SBORROWx(a, b) is 1 if a - b overflows as signed numbers',
    'POPCOUNT': 'POPCOUNT(v) counts how many bits are set to 1',
    'code': '"code *" means "pointer to a function" - the program is calling a function through a variable',
    'in_': 'names like in_RAX / in_FS_OFFSET are raw CPU registers the decompiler could not trace',
    'unaff_': 'names like unaff_RBX are CPU registers the decompiler could not trace',
    'extraout_': 'names like extraout_RAX are leftover values returned by a call the decompiler did not fully understand',
    'struct': ('*(int *)(p + 8) means "the int stored 8 bytes after where p points" - usually a field '
               'of a struct. In Ghidra: right-click the variable > Auto Create Structure'),
    'goto': 'goto jumps straight to a label (LAB_...) - the decompiler could not turn this part into a normal loop/if',
}
