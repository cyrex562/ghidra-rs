
undefined * unixNextSystemCall(undefined8 param_1,char *param_2)

{
  int iVar1;
  int iVar2;
  undefined **ppuVar3;
  
  if (param_2 == (char *)0x0) {
    iVar2 = 0;
LAB_0040605c:
    ppuVar3 = &PTR_posixOpen_004db208 + (long)iVar2 * 3;
    do {
      if (*ppuVar3 != (undefined *)0x0) {
        return (&aSyscall)[(long)iVar2 * 3];
      }
      iVar2 = iVar2 + 1;
      ppuVar3 = ppuVar3 + 3;
    } while (iVar2 != 0x1d);
  }
  else {
    ppuVar3 = &aSyscall;
    iVar2 = 0;
    do {
      iVar2 = iVar2 + 1;
      iVar1 = strcmp(param_2,*ppuVar3);
      if (iVar1 == 0) goto LAB_0040605c;
      ppuVar3 = ppuVar3 + 3;
    } while (iVar2 != 0x1c);
  }
  return (undefined *)0x0;
}

