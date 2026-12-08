
int FUN_140001670(int param_1)

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  
  iVar1 = 0;
  uVar3 = 0;
  if (0 < param_1) {
    do {
      if (3 < (uint)uVar3) {
        return iVar1;
      }
      uVar2 = (uint)uVar3 + 1;
      iVar1 = iVar1 + (&DAT_1400060e0)[uVar3 * 4] + (&DAT_1400060d0)[uVar3 * 6];
      uVar3 = (ulonglong)uVar2;
    } while ((int)uVar2 < param_1);
  }
  return iVar1;
}

