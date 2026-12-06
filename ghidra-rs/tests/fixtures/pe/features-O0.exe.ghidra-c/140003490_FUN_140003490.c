
void FUN_140003490(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  if (DAT_14003924c != '\0') {
    return;
  }
  DAT_14003924c = 1;
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_140034938)[uVar1] != 0);
  if (uVar2 != 0) {
    uVar3 = (ulonglong)uVar2;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)(&DAT_140034940)[uVar3])();
    } while ((int)uVar3 != 0);
  }
  FUN_140003250();
  return;
}

