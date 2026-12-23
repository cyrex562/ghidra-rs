
void FUN_1400d1570(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  if (DAT_14011fd0c != '\0') {
    return;
  }
  DAT_14011fd0c = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_140112268)[uVar1] != 0);
  if (uVar2 != 0) {
    uVar3 = (ulonglong)uVar2;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)(&DAT_140112270)[uVar3])();
    } while ((int)uVar3 != 0);
  }
  FUN_1400d1330();
  return;
}

