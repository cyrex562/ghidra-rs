
void FUN_1400017e0(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  
  uVar2 = 0xffffffff;
  do {
    uVar1 = uVar2 + 2;
    uVar2 = uVar2 + 1;
  } while ((&DAT_1400334e8)[uVar1] != 0);
  if (uVar2 != 0) {
    uVar3 = (ulonglong)uVar2;
    do {
      uVar3 = uVar3 - 1;
      (*(code *)(&DAT_1400334f0)[uVar3])();
    } while ((int)uVar3 != 0);
  }
  FUN_140001610();
  return;
}

