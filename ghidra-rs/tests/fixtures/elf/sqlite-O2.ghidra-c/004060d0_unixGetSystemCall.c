
undefined * unixGetSystemCall(undefined8 param_1,char *param_2)

{
  int iVar1;
  uint uVar2;
  ulong uVar3;
  undefined **ppuVar4;
  
  ppuVar4 = &aSyscall;
  uVar3 = 0;
  do {
    iVar1 = strcmp(param_2,*ppuVar4);
    if (iVar1 == 0) {
      return (&PTR_posixOpen_004db208)[uVar3 * 3];
    }
    uVar2 = (int)uVar3 + 1;
    uVar3 = (ulong)uVar2;
    ppuVar4 = ppuVar4 + 3;
  } while (uVar2 != 0x1d);
  return (undefined *)0x0;
}

