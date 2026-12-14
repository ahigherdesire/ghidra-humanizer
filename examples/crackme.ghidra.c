
undefined8 FUN_00101189(char *param_1)

{
  size_t sVar1;
  int local_c;

  sVar1 = strlen(param_1);
  if (sVar1 != 0xc) {
    return 0;
  }
  local_c = 0;
  while( true ) {
    sVar1 = strlen(param_1);
    if (sVar1 <= (ulong)(long)local_c) break;
    param_1[local_c] = param_1[local_c] ^ 0x13;
    local_c = local_c + 1;
  }
  return 1;
}



/* WARNING: Removing unreachable block (ram,0x00101300) */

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
    iVar1 = FUN_00101189(local_78);
    if (iVar1 == 0) {
      puts("Wrong length!");
      uVar2 = 1;
    }
    else {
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
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

