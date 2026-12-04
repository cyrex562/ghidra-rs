
void FUN_140004f40(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  if (DAT_1400735c4 != '\0') {
    return;
  }
  DAT_1400735c4 = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_140069228)[uVar1] != 0);
  if (uVar2 != 0) {
    uVar3 = (ulonglong)uVar2;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)(&DAT_140069230)[uVar3])();
    } while ((int)uVar3 != 0);
  }
  FUN_140004d00();
  return;
}

