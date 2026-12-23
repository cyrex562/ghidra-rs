
undefined * unixGetSystemCall(undefined8 param_1,char *param_2)

{
  int iVar1;
  undefined **ppuVar2;
  long lVar3;
  
  ppuVar2 = &PTR_posixOpen_01118718;
  lVar3 = 0x1d;
  do {
    iVar1 = strcmp(param_2,ppuVar2[-1]);
    if (iVar1 == 0) {
      return *ppuVar2;
    }
    lVar3 = lVar3 + -1;
    ppuVar2 = ppuVar2 + 3;
  } while (lVar3 != 0);
  return (undefined *)0x0;
}

