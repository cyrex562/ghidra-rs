
void FUN_180002230(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  if (DAT_180038140 != '\0') {
    return;
  }
  DAT_180038140 = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_1800334c8)[uVar1] != 0);
  if (uVar2 != 0) {
    uVar3 = (ulonglong)uVar2;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)(&DAT_1800334d0)[uVar3])();
    } while ((int)uVar3 != 0);
  }
  atexit(FUN_180002170);
  return;
}

