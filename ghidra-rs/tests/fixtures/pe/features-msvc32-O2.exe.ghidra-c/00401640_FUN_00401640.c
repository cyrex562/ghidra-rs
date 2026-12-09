
int __cdecl FUN_00401640(int param_1)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  
  iVar1 = 0;
  uVar2 = 0;
  if (0 < param_1) {
    do {
      if (3 < uVar2) {
        return iVar1;
      }
      uVar3 = uVar2 + 1;
      iVar1 = iVar1 + (&DAT_004050b8)[uVar2 * 4] + (&DAT_004050a8)[uVar2 * 6];
      uVar2 = uVar3;
    } while ((int)uVar3 < param_1);
  }
  return iVar1;
}

