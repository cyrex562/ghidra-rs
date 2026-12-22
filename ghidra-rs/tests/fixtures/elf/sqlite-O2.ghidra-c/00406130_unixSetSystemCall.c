
undefined8 unixSetSystemCall(undefined8 param_1,char *param_2,undefined *param_3)

{
  int iVar1;
  uint uVar2;
  ulong uVar3;
  undefined **ppuVar4;
  
  if (param_2 == (char *)0x0) {
    ppuVar4 = &PTR_posixOpen_004db208;
    do {
      if (ppuVar4[1] != (undefined *)0x0) {
        *ppuVar4 = ppuVar4[1];
      }
      ppuVar4 = ppuVar4 + 3;
    } while (ppuVar4 != (undefined **)&stderr);
    return 0;
  }
  ppuVar4 = &aSyscall;
  uVar3 = 0;
  do {
    iVar1 = strcmp(param_2,*ppuVar4);
    if (iVar1 == 0) {
      if ((&DAT_004db210)[uVar3 * 3] == 0) {
        (&DAT_004db210)[uVar3 * 3] = (&PTR_posixOpen_004db208)[uVar3 * 3];
      }
      if (param_3 == (undefined *)0x0) {
        param_3 = (undefined *)(&DAT_004db210)[uVar3 * 3];
      }
      (&PTR_posixOpen_004db208)[uVar3 * 3] = param_3;
      return 0;
    }
    uVar2 = (int)uVar3 + 1;
    uVar3 = (ulong)uVar2;
    ppuVar4 = ppuVar4 + 3;
  } while (uVar2 != 0x1d);
  return 0xc;
}

