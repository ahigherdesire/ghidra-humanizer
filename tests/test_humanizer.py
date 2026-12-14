"""
Tests. Run them with:

    python3 -m unittest discover -s tests -v
"""
from __future__ import print_function

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'ghidra_scripts'))

import humanizer  # noqa: E402

PLAIN = humanizer.Options(explain=False, header=False)


def run(body, sig='undefined8 FUN_00101000(void)', decls='', options=PLAIN):
    """Wrap a function body the way Ghidra prints it, humanize, return the
    body lines (without the signature and closing brace)."""
    text = '\n%s\n\n{\n%s%s}\n' % (sig, (decls + '  \n') if decls else '', body)
    out = humanizer.humanize(text, options)
    lines = out.rstrip('\n').split('\n')
    start = [i for i, l in enumerate(lines) if l.endswith('{') and '(' in l][0]
    return '\n'.join(lines[start + 1:-1])


def read(name):
    with io.open(os.path.join(ROOT, 'examples', name), encoding='utf-8') as fh:
        return fh.read()


class Examples(unittest.TestCase):
    """The before/after files in examples/ must stay exactly the same."""

    def test_examples_match(self):
        for name in sorted(os.listdir(os.path.join(ROOT, 'examples'))):
            if not name.endswith('.ghidra.c'):
                continue
            expected = read(name.replace('.ghidra.c', '.readable.c'))
            self.assertEqual(humanizer.humanize(read(name)), expected, name)

    @unittest.skipUnless(shutil.which('gcc') if hasattr(shutil, 'which') else False, 'needs gcc')
    def test_examples_compile(self):
        """The cleaned-up code should be real C that a compiler accepts."""
        stub = ('#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n'
                '#include <stdbool.h>\nchar DAT_00102010[] = "%d";\n')
        for name in ('crackme', 'menu'):
            code = humanizer.humanize(read(name + '.ghidra.c'))
            d = tempfile.mkdtemp()
            path = os.path.join(d, name + '.c')
            with io.open(path, 'w', encoding='utf-8') as fh:
                fh.write(stub + code)
            p = subprocess.run(['gcc', '-fsyntax-only', '-Wno-implicit-function-declaration', path],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(p.returncode, 0, p.stdout.decode())


class Cleanup(unittest.TestCase):

    def test_stack_canary_not_equal(self):
        out = run('  local_10 = *(long *)(in_FS_OFFSET + 0x28);\n'
                  '  puts("hi");\n'
                  '  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {\n'
                  '                    /* WARNING: Subroutine does not return */\n'
                  '    __stack_chk_fail();\n'
                  '  }\n'
                  '  return 0;\n',
                  decls='  long in_FS_OFFSET;\n  long local_10;\n')
        self.assertEqual(out, '  puts("hi");\n  return 0;')

    def test_stack_canary_subtract_form(self):
        out = run('  local_10 = *(long *)(in_FS_OFFSET + 0x28);\n'
                  '  puts("hi");\n'
                  '  if (local_10 - *(long *)(in_FS_OFFSET + 0x28) == 0) {\n'
                  '    return 0;\n'
                  '  }\n'
                  '                    /* WARNING: Subroutine does not return */\n'
                  '  __stack_chk_fail();\n',
                  decls='  long in_FS_OFFSET;\n  long local_10;\n')
        self.assertEqual(out, '  puts("hi");\n  return 0;')

    def test_windows_cookie(self):
        out = run('  local_8 = DAT_00403004 ^ (uint)&stack0xfffffffc;\n'
                  '  puts("hi");\n'
                  '  __security_check_cookie(local_8 ^ (uint)&stack0xfffffffc);\n'
                  '  return;\n',
                  sig='void FUN_00401000(void)', decls='  uint local_8;\n')
        self.assertEqual(out, '  puts("hi");')

    def test_chk_functions(self):
        out = run('  __printf_chk(1,"%d\\n",local_c);\n'
                  '  __isoc99_scanf("%d",&local_c);\n'
                  '  __memcpy_chk(local_28,local_48,0x10,0x20);\n',
                  sig='void FUN_1(void)',
                  decls='  int local_c;\n  char local_28 [32];\n  char local_48 [32];\n')
        self.assertIn('printf("%d\\n", ', out)
        self.assertIn('scanf("%d", &', out)
        self.assertIn('memcpy(', out)
        self.assertNotIn('_chk', out)

    def test_strings_are_never_touched(self):
        out = run('  puts("local_10 = local_10 + 1; 0x10 (ulong)");\n  return;\n',
                  sig='void FUN_1(void)')
        self.assertEqual(out, '  puts("local_10 = local_10 + 1; 0x10 (ulong)");')

    def test_main_argv(self):
        out = humanizer.humanize(
            'undefined8 main(int param_1,long param_2)\n{\n'
            '  puts(*(char **)(param_2 + 8));\n  return 0;\n}\n', PLAIN)
        self.assertIn('int main(int argc, char **argv) {', out)
        self.assertIn('puts(argv[1]);', out)

    def test_main_found_through_libc_start_main(self):
        out = humanizer.humanize(
            'void entry(void)\n{\n  __libc_start_main(FUN_00101149,0,0);\n  return;\n}\n\n'
            'undefined8 FUN_00101149(void)\n{\n  return 0;\n}\n', PLAIN)
        self.assertIn('int main(void) {', out)

    def test_null(self):
        out = run('  if (local_10 == (char *)0x0) {\n    return 1;\n  }\n  return 0;\n',
                  decls='  char *local_10;\n')
        self.assertIn('== NULL', out)

    def test_ghidra_helpers(self):
        out = run('  local_10 = CONCAT44(local_8,local_c);\n'
                  '  local_14 = SUB84(local_10,0);\n'
                  '  local_18 = ZEXT48(local_c);\n'
                  '  return 0;\n',
                  decls='  uint local_8;\n  uint local_c;\n  ulong local_10;\n'
                        '  uint local_14;\n  ulong local_18;\n')
        self.assertNotIn('CONCAT', out)
        self.assertNotIn('SUB84', out)
        self.assertNotIn('ZEXT', out)
        self.assertIn('<< 32', out)


class Structure(unittest.TestCase):

    def test_inline_temp(self):
        out = run('  iVar1 = strcmp(local_28,"abc");\n'
                  '  if (iVar1 == 0) {\n    puts("yes");\n  }\n  return;\n',
                  sig='void FUN_1(void)', decls='  int iVar1;\n  char local_28 [32];\n')
        self.assertIn('if (strcmp(', out)
        self.assertNotIn('iVar1', out)

    def test_temp_used_twice_is_kept(self):
        out = run('  iVar1 = rand();\n  printf("%d %d",iVar1,iVar1);\n  return;\n',
                  sig='void FUN_1(void)', decls='  int iVar1;\n')
        self.assertIn('= rand();', out)

    def test_inline_does_not_move_call_into_loop_condition(self):
        out = run('  iVar1 = rand();\n  while (iVar1 != 0) {\n    puts("x");\n  }\n  return;\n',
                  sig='void FUN_1(void)', decls='  int iVar1;\n')
        self.assertIn('= rand();', out)

    def test_increment(self):
        out = run('  local_c = local_c + 1;\n  local_c = local_c - 1;\n'
                  '  local_c = local_c * 3;\n  local_c = local_c - 2 + 1;\n  return;\n',
                  sig='void FUN_1(void)', decls='  int local_c;\n')
        lines = [l.strip() for l in out.split('\n')]
        self.assertIn('value++;', lines)
        self.assertIn('value--;', lines)
        self.assertIn('value *= 3;', lines)
        # x = x - 2 + 1 is NOT x -= 2 + 1
        self.assertIn('value = value - 2 + 1;', lines)

    def test_while_true_break_first(self):
        out = run('  while( true ) {\n    if (9 < local_c) break;\n    local_c = local_c + 1;\n  }\n'
                  '  return;\n', sig='void FUN_1(int param_1)', decls='  int local_c;\n')
        self.assertIn('while (value <= 9) {', out)

    def test_while_true_break_last(self):
        out = run('  while( true ) {\n    puts("x");\n    if (param_1 == 0) break;\n  }\n'
                  '  return;\n', sig='void FUN_1(int param_1)')
        self.assertIn('do {', out)
        self.assertIn('} while (arg1 != 0);', out)

    def test_while_to_for(self):
        out = run('  local_c = 0;\n  while (local_c < 10) {\n    puts("x");\n'
                  '    local_c = local_c + 1;\n  }\n  return;\n',
                  sig='void FUN_1(void)', decls='  int local_c;\n')
        self.assertIn('for (int i = 0; i < 10; i++) {', out)

    def test_else_if(self):
        out = run('  if (param_1 == 1) {\n    puts("a");\n  }\n  else {\n'
                  '    if (param_1 == 2) {\n      puts("b");\n    }\n    else {\n'
                  '      puts("c");\n    }\n  }\n  return;\n', sig='void FUN_1(int param_1)')
        self.assertEqual(out, '  if (arg1 == 1) {\n    puts("a");\n  } else if (arg1 == 2) {\n'
                              '    puts("b");\n  } else {\n    puts("c");\n  }')

    def test_early_return(self):
        out = run('  if (param_1 == 0) {\n    uVar1 = 1;\n  }\n  else {\n'
                  '    puts("x");\n    uVar1 = 2;\n  }\n  return uVar1;\n',
                  sig='undefined8 FUN_1(int param_1)', decls='  undefined8 uVar1;\n')
        self.assertEqual(out, '  if (arg1 == 0) {\n    return 1;\n  }\n  puts("x");\n  return 2;')

    def test_no_early_return_out_of_a_loop(self):
        body = ('  uVar1 = 0;\n  while (param_1 < 10) {\n    uVar1 = 5;\n'
                '    param_1 = param_1 + 1;\n  }\n  return uVar1;\n')
        out = run(body, sig='undefined8 FUN_1(int param_1)', decls='  undefined8 uVar1;\n')
        self.assertIn('return result;', out)

    def test_yoda_conditions(self):
        out = run('  if (10 < param_1) {\n    puts("x");\n  }\n  return;\n',
                  sig='void FUN_1(int param_1)')
        self.assertIn('if (arg1 > 10) {', out)

    def test_declaration_moves_to_first_use(self):
        out = run('  puts("start");\n  local_c = rand();\n  printf("%d",local_c);\n  return;\n',
                  sig='void FUN_1(void)', decls='  int local_c;\n')
        self.assertIn('int random_num = rand();', out)

    def test_no_declaration_right_after_case_label(self):
        out = run('  switch(param_1) {\n  case 1:\n    local_c = rand();\n'
                  '    printf("%d",local_c);\n    break;\n  }\n  return;\n',
                  sig='void FUN_1(int param_1)', decls='  int local_c;\n')
        self.assertNotIn('int random_num = rand()', out)


class Names(unittest.TestCase):

    def test_prompt_names_the_input(self):
        out = run('  printf("Enter your password: ");\n  fgets(local_48,0x40,stdin);\n'
                  '  puts(local_48);\n  return;\n',
                  sig='void FUN_1(void)', decls='  char local_48 [64];\n')
        self.assertIn('char password[64];', humanizer.humanize(
            '\nvoid FUN_1(void)\n\n{\n  char local_48 [64];\n  \n'
            '  printf("Enter your password: ");\n  fgets(local_48,0x40,stdin);\n  return;\n}\n', PLAIN))
        self.assertIn('fgets(password, 64, stdin);', out)

    def test_printf_label(self):
        out = run('  local_c = rand();\n  printf("Score: %d\\n",local_c);\n  return;\n',
                  sig='void FUN_1(void)', decls='  int local_c;\n')
        self.assertIn('int score = rand();', out)

    def test_loop_counters(self):
        out = run('  for (local_10 = 0; local_10 < 3; local_10 = local_10 + 1) {\n'
                  '    for (local_c = 0; local_c < 3; local_c = local_c + 1) {\n'
                  '      puts("x");\n    }\n  }\n  return;\n',
                  sig='void FUN_1(void)', decls='  int local_10;\n  int local_c;\n')
        self.assertIn('for (int i = 0; i < 3; i++)', out)
        self.assertIn('for (int j = 0; j < 3; j++)', out)

    def test_names_dont_clash_with_globals(self):
        out = run('  local_c = rand();\n  printf("%d %d",local_c,random_num);\n  return;\n',
                  sig='void FUN_1(void)', decls='  int local_c;\n')
        self.assertIn('int random_num2 = rand();', out)


class Safety(unittest.TestCase):

    def test_unparseable_input_passes_through(self):
        text = 'this is not C at all {{{ ]]]\n'
        self.assertEqual(humanizer.humanize(text), text)

    def test_crash_in_a_pass_keeps_the_original(self):
        from humanizer import structure
        old = structure.loops

        def boom(f):
            raise ValueError('test')
        structure.loops = boom
        try:
            out = humanizer.humanize('void FUN_1(void)\n{\n  local_c = 1;\n  return;\n}\n')
        finally:
            structure.loops = old
        self.assertIn('could not clean up', out)
        self.assertIn('local_c = 1;', out)


if __name__ == '__main__':
    unittest.main()
