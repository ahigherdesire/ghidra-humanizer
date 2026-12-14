// FUN_001012a9
//   takes:   int *values, int count
//   returns: nothing
//   uses:    printf, putchar
//   renamed: count=param_2, i=local_c, values=param_1
void FUN_001012a9(int *values, int count) {
  for (int i = 0; i < count; i++) {
    // printf(): prints text to the screen (%d, %s, ... get filled in with the values after it)
    printf("%d ", values[i]);
  }
  // putchar(): prints a single character
  putchar('\n');
}

// FUN_00101300
//   takes:   nothing
//   returns: int
//   uses:    malloc, puts, exit, printf, scanf, free
//   calls:   FUN_001012a9
//   renamed: buf=__ptr, i=local_24, numbers=local_2c, total=local_28
//   note: DAT_00102010 is text stored in the program (probably a format like "%d") - double-click it in Ghidra to see it
int FUN_00101300(void) {
  int numbers;

  // malloc(): reserves a block of memory (size bytes) and gives back a pointer to it
  int *buf = malloc(10 * sizeof(int));
  if (buf == NULL) {
    // puts(): prints a line of text to the screen
    puts("out of memory");
    // exit(): ends the program right away
    exit(1);
  }
  int total = 0;
  do {
    // printf(): prints text to the screen (%d, %s, ... get filled in with the values after it)
    printf("How many numbers? ");
    // scanf(): reads input typed by the user into the variables after the format
    scanf(&DAT_00102010, &numbers);
  } while (numbers > 10);
  for (int i = 0; i < numbers; i++) {
    buf[i] = i * i;
    total += buf[i];
  }
  FUN_001012a9(buf, numbers);
  printf("Total: %d\n", total);
  switch (total) {
  case 0:
    puts("nothing");
    break;
  case 1:
    puts("one");
    break;
  default:
    if (total % 2 == 0) {
      puts("even");
    } else if (total < 100) {
      puts("small odd");
    } else if (total < 1000) {
      puts("medium odd");
    } else {
      puts("big odd");
    }
  }
  // free(): gives memory from malloc back to the system
  free(buf);
  return 0;
}

// FUN_00101400
//   takes:   unsigned int arg1, unsigned int arg2
//   returns: unsigned long
//   renamed: arg1=param_1, arg2=param_2, value=uVar1
unsigned long FUN_00101400(unsigned int arg1, unsigned int arg2) {
  unsigned long value = (unsigned long)arg1 << 32 | arg2;
  if ((arg1 & 0xff) != 65) {
    value ^= 0xdeadbeef;
  }
  return value >> 3;
}

// FUN_00401000
//   takes:   int arg1
//   returns: int
//   uses:    fopen, fgets, fclose, puts
//   renamed: arg1=param_1, file=_File, line=local_108
int FUN_00401000(int arg1) {
  char line[256];

  // fopen(): opens a file ("r" = read, "w" = write) - NULL means it failed
  FILE *file = fopen("flag.txt", "r");
  if (file == NULL) {
    return -1;
  }
  // fgets(): reads one line of text (from a file or stdin = the keyboard)
  fgets(line, 256, file);
  // fclose(): closes a file opened with fopen
  fclose(file);
  if (arg1 == 1337) {
    // puts(): prints a line of text to the screen
    puts(line);
  }
  return 0;
}

// FUN_00101500
//   takes:   nothing
//   returns: nothing
//   uses:    getchar, putchar, puts
//   renamed: ch=iVar1
//   note: goto jumps straight to a label (LAB_...) - the decompiler could not turn this part into a normal loop/if
void FUN_00101500(void) {
  while (true) {
    // getchar(): reads one character from the keyboard
    int ch = getchar();
    if (ch == EOF) break;
    if (ch == '\n') goto LAB_00101530;
    // putchar(): prints a single character
    putchar(ch);
  }
  return;
LAB_00101530:
  // puts(): prints a line of text to the screen
  puts("<newline>");
}
