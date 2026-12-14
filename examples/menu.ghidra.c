
void FUN_001012a9(long param_1,int param_2)

{
  int local_c;

  for (local_c = 0; local_c < param_2; local_c = local_c + 1) {
    __printf_chk(1,"%d ",*(undefined4 *)(param_1 + (long)local_c * 4));
  }
  putchar(10);
  return;
}



undefined8 FUN_00101300(void)

{
  int iVar1;
  void *__ptr;
  long in_FS_OFFSET;
  int local_2c;
  int local_28;
  int local_24;
  long local_20;

  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  __ptr = malloc(0x28);
  if (__ptr == (void *)0x0) {
    puts("out of memory");
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  local_28 = 0;
  do {
    __printf_chk(1,"How many numbers? ");
    __isoc99_scanf(&DAT_00102010,&local_2c);
  } while (10 < local_2c);
  local_24 = 0;
  while (local_24 < local_2c) {
    *(int *)((long)__ptr + (long)local_24 * 4) = local_24 * local_24;
    local_28 = local_28 + *(int *)((long)__ptr + (long)local_24 * 4);
    local_24 = local_24 + 1;
  }
  FUN_001012a9(__ptr,local_2c);
  __printf_chk(1,"Total: %d\n",local_28);
  switch(local_28) {
  case 0:
    puts("nothing");
    break;
  case 1:
    puts("one");
    break;
  default:
    iVar1 = local_28 % 2;
    if (iVar1 == 0) {
      puts("even");
    }
    else {
      if (local_28 < 100) {
        puts("small odd");
      }
      else {
        if (local_28 < 1000) {
          puts("medium odd");
        }
        else {
          puts("big odd");
        }
      }
    }
  }
  free(__ptr);
  if (local_20 - *(long *)(in_FS_OFFSET + 0x28) == 0) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}



/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulong FUN_00101400(uint param_1,uint param_2)

{
  ulong uVar1;
  bool bVar2;

  uVar1 = CONCAT44(param_1,param_2);
  bVar2 = (param_1 & 0xff) == 0x41;
  if (bVar2 == false) {
    uVar1 = uVar1 ^ 0xdeadbeef;
  }
  return uVar1 >> 3;
}



int __cdecl FUN_00401000(int param_1)

{
  FILE *_File;
  int iVar1;
  uint local_8;
  char local_108 [256];

  local_8 = DAT_00403004 ^ (uint)&stack0xfffffffc;
  _File = fopen("flag.txt","r");
  if (_File == (FILE *)0x0) {
    iVar1 = -1;
  }
  else {
    fgets(local_108,0x100,_File);
    fclose(_File);
    if (param_1 == 0x539) {
      puts(local_108);
    }
    iVar1 = 0;
  }
  __security_check_cookie(local_8 ^ (uint)&stack0xfffffffc);
  return iVar1;
}



void FUN_00101500(void)

{
  int iVar1;

  while( true ) {
    iVar1 = getchar();
    if (iVar1 == -1) break;
    if (iVar1 == 10) goto LAB_00101530;
    putchar(iVar1);
  }
  return;
LAB_00101530:
  puts("<newline>");
  return;
}

