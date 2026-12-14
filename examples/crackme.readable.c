// FUN_00101189
//   takes:   char *str
//   returns: int
//   uses:    strlen
//   renamed: i=local_c, str=param_1
int FUN_00101189(char *str) {
  // strlen(): counts how many characters are in a string
  if (strlen(str) != 12) {
    return 0;
  }
  for (int i = 0; i < strlen(str); i++) {
    str[i] ^= 0x13;
  }
  return 1;
}

// main: the program starts running here.
//   argc = how many command-line arguments there are (including the program name)
//   argv = the arguments as strings: argv[1] is the first one you typed
//   uses:    printf, fgets, strcspn, puts, strcmp
//   calls:   FUN_00101189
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
  if (FUN_00101189(password) == 0) {
    // puts(): prints a line of text to the screen
    puts("Wrong length!");
    return 1;
  }
  // strcmp(): compares two strings - gives back 0 if they are the same
  if (strcmp(password, "secret_key!!") == 0) {
    puts("Correct!");
    return 0;
  }
  for (int i = 0; i < 3; i++) {
    printf("Attempt: %d\n", i + 1);
  }
  return 1;
}
