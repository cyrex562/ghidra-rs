
undefined * unixNextSystemCall(undefined8 param_1,char *param_2)

{
  bool bVar1;
  int iVar2;
  ulong uVar3;
  undefined **ppuVar4;
  long lVar5;
  undefined **ppuVar6;
  
  if (param_2 == (char *)0x0) {
    lVar5 = -1;
  }
  else {
    lVar5 = 0;
    ppuVar6 = &aSyscall;
    do {
      iVar2 = strcmp(param_2,*ppuVar6);
      if (iVar2 == 0) break;
      lVar5 = lVar5 + 1;
      ppuVar6 = ppuVar6 + 3;
    } while (lVar5 != 0x1c);
    lVar5 = (long)(int)lVar5;
  }
  uVar3 = lVar5 - 0x1d;
  ppuVar6 = &PTR_close_01118730 + (long)(int)lVar5 * 3;
  do {
    ppuVar4 = ppuVar6;
    bVar1 = 0xfffffffffffffffe < uVar3;
    uVar3 = uVar3 + 1;
    if (bVar1) {
      return (undefined *)0x0;
    }
    ppuVar6 = ppuVar4 + 3;
  } while (*ppuVar4 == (undefined *)0x0);
  return ppuVar4[-1];
}

