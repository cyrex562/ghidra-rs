
undefined8 sqlite3VdbeMemExpandBlob(int *param_1)

{
  undefined8 uVar1;
  int iVar2;
  
  iVar2 = *param_1 + param_1[3];
  if (iVar2 < 1) {
    if ((*(byte *)(param_1 + 2) & 0x10) == 0) {
      return 0;
    }
    iVar2 = 1;
  }
  iVar2 = sqlite3VdbeMemGrow(param_1,iVar2,1);
  uVar1 = 7;
  if (iVar2 == 0) {
    memset((void *)((long)param_1[3] + *(long *)(param_1 + 4)),0,(long)*param_1);
    *(ushort *)(param_1 + 2) = *(ushort *)(param_1 + 2) & 0xbdff;
    param_1[3] = param_1[3] + *param_1;
    uVar1 = 0;
  }
  return uVar1;
}

