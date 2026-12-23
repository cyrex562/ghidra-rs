
undefined8 sqlite3VdbeMemExpandBlob(int *param_1)

{
  int iVar1;
  undefined8 uVar2;
  
  iVar1 = *param_1 + param_1[3];
  if (iVar1 == 0 || iVar1 < 0 != SCARRY4(*param_1,param_1[3])) {
    if ((*(ushort *)(param_1 + 2) >> 4 & 1) == 0) {
      return 0;
    }
    iVar1 = 1;
  }
  iVar1 = sqlite3VdbeMemGrow(param_1,iVar1,1);
  if (iVar1 == 0) {
    fastMemset((____u8)(*(long *)(param_1 + 4) + (long)param_1[3]),0,(long)*param_1);
    uVar2 = 0;
    param_1[3] = param_1[3] + *param_1;
    *(ushort *)(param_1 + 2) = *(ushort *)(param_1 + 2) & 0xbdff;
  }
  else {
    uVar2 = 7;
  }
  return uVar2;
}

