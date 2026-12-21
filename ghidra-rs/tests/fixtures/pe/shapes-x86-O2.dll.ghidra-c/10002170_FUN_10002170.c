
void FUN_10002170(void)

{
  int *piVar1;
  int iVar2;
  
  if (DAT_10041100 == '\0') {
    DAT_10041100 = '\x01';
    iVar2 = -1;
    do {
      piVar1 = &DAT_1003e588 + iVar2;
      iVar2 = iVar2 + 1;
    } while (*piVar1 != 0);
    for (; iVar2 != 0; iVar2 = iVar2 + -1) {
      (*(code *)(&DAT_1003e580)[iVar2])();
    }
    atexit((_func_4879 *)&LAB_100020f0);
  }
  return;
}

