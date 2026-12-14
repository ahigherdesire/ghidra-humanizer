# ghidra-humanizer

Ghidra's decompiler is great, but its output looks like a robot wrote it:
`local_7c`, `iVar1`, `undefined8`, `__printf_chk(1, ...)`, `*(undefined8 *)(param_2 + 8)`.
You end up pasting it into a chatbot just to find out what it does.

**ghidra-humanizer rewrites that output so it reads like code a person wrote,** and
adds short comments for beginners. You read it yourself and actually learn.

### Before (Ghidra)

```c
undefined8 main(int param_1,long param_2)
{
  int iVar1;
  undefined8 uVar2;
  size_t sVar3;
  long in_FS_OFFSET;
  int local_7c;
  char local_78 [104];
  long local_10;

  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1 < 2) {
    __printf_chk(1,"usage: %s <name>\n",*(undefined8 *)(param_2 + 8));
    uVar2 = 1;
  }
  else {
    __printf_chk(1,"Enter the password: ");
    fgets(local_78,100,stdin);
    sVar3 = strcspn(local_78,"\n");
    local_78[sVar3] = '\0';
    iVar1 = strcmp(local_78,"secret_key!!");
    if (iVar1 == 0) {
      puts("Correct!");
      uVar2 = 0;
    }
    else {
      for (local_7c = 0; local_7c < 3; local_7c = local_7c + 1) {
        __printf_chk(1,"Attempt: %d\n",(ulong)(local_7c + 1));
      }
      uVar2 = 1;
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}
```

### After (ghidra-humanizer)

```c
// main: the program starts running here.
//   argc = how many command-line arguments there are (including the program name)
//   argv = the arguments as strings: argv[1] is the first one you typed
//   uses:    printf, fgets, strcspn, strcmp, puts
//   renamed: argc=param_1, argv=param_2, i=local_7c, password=local_78
int main(int argc, char **argv) {
  char password[104];

  if (argc < 2) {
    // printf(): prints text to the screen (%d, %s, ... get filled in with the values after it)
    printf("usage: %s <name>\n", argv[1]);
    return 1;
  }
  printf("Enter the password: ");
  // fgets(): reads one line of text (from a file or stdin = the keyboard)
  fgets(password, 100, stdin);
  // strcspn(): counts characters until one from reject shows up - strcspn(s, "\n") finds the newline
  password[strcspn(password, "\n")] = '\0';
  // strcmp(): compares two strings - gives back 0 if they are the same
  if (strcmp(password, "secret_key!!") == 0) {
    // puts(): prints a line of text to the screen
    puts("Correct!");
    return 0;
  }
  for (int i = 0; i < 3; i++) {
    printf("Attempt: %d\n", i + 1);
  }
  return 1;
}
```

More before/after files are in [`examples/`](examples).

The `renamed:` line tells you which Ghidra name each new name came from, so you
can always find the same variable back in Ghidra.

---

## Setup (Ghidra)

1. Download this folder (or `git clone` the repo).
2. In Ghidra, open a program in the CodeBrowser.
3. **Window → Script Manager**.
4. Click the **Manage Script Directories** button (the icon that looks like a
   bulleted list, top-right of the Script Manager).
5. Click **+** and pick the `ghidra_scripts` folder from this project. Close that window.
6. In the Script Manager, open the **Humanizer** folder on the left. You'll see three scripts.

That's it. No Python install needed: the scripts run on Ghidra's built-in
Python (Jython). They also work with PyGhidra (Python 3) if that's what you use.

## Using it

| Script | Shortcut | What it does |
|---|---|---|
| **Humanize.py** | `Ctrl+Shift+H` | Click inside any function, press the shortcut. A window pops up with the readable version (also printed in the Console). |
| **HumanizeRename.py** | `Ctrl+Shift+R` | Renames the variables *inside Ghidra* (`local_78` becomes `password`), so Ghidra's own Decompile window gets easier to read too. `Ctrl+Z` undoes it. |
| **HumanizeExportAll.py** | (menu) | Saves the whole program as one readable `.c` file. It can skip compiler boilerplate like `_start` and `frame_dummy`. |

The shortcuts and menu entries (**Tools → Humanizer**) show up once you've run
each script once from the Script Manager (or tick the "In Tool" box next to them).

**Tip:** the decompiler can't know what a function is *for*, so they stay called
`FUN_00101189`. Once you figure one out, click its name in Ghidra and press `L`
to rename it. Re-run the humanizer and every call to it updates.

## Using it without Ghidra

Copy code out of Ghidra's Decompile window into a file, then:

```bash
python3 humanize.py decompiled.c
```

```bash
python3 humanize.py decompiled.c -o readable.c
```

Options: `--no-explain` (no beginner comments), `--no-header` (no summary above
each function), `--no-rename` (keep Ghidra's variable names).

---

## What it changes

| Ghidra writes | You get | Why |
|---|---|---|
| `local_78`, `iVar1`, `param_1` | `password`, `len`, `argc`, `i`, `count`... | Names are guessed from how the variable is used (see below) |
| `undefined8`, `uint`, `ulong` | `long`, `unsigned int`, `unsigned long` | Normal C type names |
| `__printf_chk(1, "...")`, `__isoc99_scanf` | `printf("...")`, `scanf` | Hardened versions the compiler swapped in |
| `local_10 = *(long *)(in_FS_OFFSET + 0x28)` ... `__stack_chk_fail()` | *(deleted)* | Stack protector the compiler added, not the programmer |
| `iVar1 = strcmp(a, b); if (iVar1 == 0)` | `if (strcmp(a, b) == 0)` | Temporary used once gets put back in place |
| `uVar2 = 1; ... return uVar2;` | `return 1;` | Early returns, like people write them |
| `x = x + 1;` / `x = x + 5;` | `x++;` / `x += 5;` | |
| `while (true) { if (9 < i) break; ...` | `while (i <= 9) {` | |
| `i = 0; while (i < n) { ...; i++; }` | `for (int i = 0; i < n; i++)` | |
| `else { if (...) {...} else {...} }` | `else if (...) {...} else {...}` | |
| `10 < x` | `x > 10` | Variable on the left |
| `*(int *)(ptr + (long)i * 4)` | `ptr[i]` (and `void *ptr` becomes `int *ptr`) | Array access, after the compiler did the maths |
| `*(char **)(param_2 + 8)` in `main` | `argv[1]` | |
| `(char *)0x0` | `NULL` | |
| `(ulong)local_7c` | `local_7c` | Casts that only exist for register sizes |
| `0x28`, `0x100` | `40`, `256` | Hex is kept where it means bits: `0xff`, `x & 0xf0` |
| `ch == 10`, `c == -1`, `putchar(0x41)` | `ch == '\n'`, `c == EOF`, `putchar('A')` | Only for variables known to hold characters |
| `CONCAT44(a, b)`, `ZEXT48(x)`, `SUB84(x, 0)` | `(unsigned long)a << 32 \| b`, `(unsigned long)x`, `(unsigned int)x` | Ghidra-only helpers turned into normal C |
| `int x;` at the top ... `x = 5;` later | `int x = 5;` right where it's used | |
| `&DAT_00102010` (inside Ghidra) | `"%d"` | The script looks up the text stored at that address |
| `__libc_start_main(FUN_00101149, ...)` | `FUN_00101149` is renamed `main` | Stripped Linux programs |

### How names are picked

Every variable collects "clues". The strongest clue wins:

| Clue | Name |
|---|---|
| parameter of `main` | `argc`, `argv` |
| filled in right after `printf("Enter the password: ")` | `password` |
| loop counter | `i`, then `j`, `k` for nested loops |
| `printf("Score: %d", x)` | `score` |
| `x = strlen(...)`, `x = fopen(...)`, `x = malloc(...)` | `len`, `file`, `buf` |
| `x = getenv("HOME")` | `home` |
| passed to `strlen(x)`, `free(x)` ... | `str`, `buf` ... |
| `for (...; i < x; ...)` | `count` |
| `return x;` | `result` |
| nothing else: by type | `buffer` (char array), `str` (char *), `ptr`, `value` |

The list of library functions it knows (names + the beginner explanations) is
in [`ghidra_scripts/humanizer/knowledge.py`](ghidra_scripts/humanizer/knowledge.py).
Add your own by copying a line.

---

## Things it leaves alone (and what they mean)

Some things can't be guessed safely. When one shows up, the summary above the
function gets a `note:` explaining it. Here they all are:

- **`*(int *)(p + 8)`**: "the int stored 8 bytes after where `p` points". Almost
  always a field of a struct. In Ghidra, right-click the variable →
  **Auto Create Structure**, and it turns into `p->field_0x8`.
- **`FUN_00101189`**: a function with no name. Rename it in Ghidra (`L`).
- **`DAT_00104010`**: a global variable. Double-click it in Ghidra to see it.
- **`goto LAB_00101530`**: the decompiler couldn't turn this into a normal
  loop or `if`. It's still correct, just jump to the label.
- **`in_RAX`, `unaff_RBX`, `extraout_EAX`**: raw CPU registers the decompiler
  couldn't trace. Usually means a function's parameters or return type are wrong
  in Ghidra. Fix the signature of the called function (right-click → Edit
  Function Signature).
- **`code *`**: a pointer to a function. `(*(code *)p)()` calls whatever function `p` points to.
- **`CARRY4`, `SBORROW4`, `POPCOUNT`**: overflow checks and bit counting.

**Always remember:** the names and types are *guesses*. The logic is the
same as Ghidra's, but if something looks off, check the original in Ghidra.

---

## How it works (if you want to read the code)

It's plain Python with no libraries, and every file starts with a comment explaining what it does. The decompiler output
is cut into functions, and each one goes through a list of small passes, in order.
Read [`ghidra_scripts/humanizer/__init__.py`](ghidra_scripts/humanizer/__init__.py)
first: the order of the passes is right there.

```
ghidra_scripts/
  Humanize.py, HumanizeRename.py, HumanizeExportAll.py   <- the Ghidra scripts
  humanizer/
    __init__.py     runs every pass, in order
    function.py     cuts the text into functions and prints them back
    cleanup.py      deletes compiler junk: canaries, __printf_chk, casts, CONCAT...
    structure.py    fixes the shape: x++, for loops, else if, early returns
    names.py        picks variable names from clues
    explain.py      beginner comments + final formatting
    knowledge.py    what every library function is called / does
    text.py         helpers that never touch text inside "strings"
    ghidra_glue.py  the only file that talks to Ghidra
humanize.py         command-line version
tests/              run with: python3 -m unittest discover -s tests
examples/           before (.ghidra.c) and after (.readable.c)
```

If a pass ever crashes on weird input, that function is printed exactly as
Ghidra wrote it, with a note at the top. You never lose code.
