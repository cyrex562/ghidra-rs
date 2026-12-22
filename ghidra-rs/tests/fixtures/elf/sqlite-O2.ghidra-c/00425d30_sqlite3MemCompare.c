
ulong sqlite3MemCompare(double *param_1,double *param_2,long param_3)

{
  ushort uVar1;
  ushort uVar2;
  ushort uVar3;
  ulong uVar4;
  
  uVar1 = *(ushort *)(param_1 + 1);
  uVar2 = *(ushort *)(param_2 + 1);
  uVar3 = uVar1 | uVar2;
  if ((uVar3 & 1) != 0) {
    return (ulong)((uVar2 & 1) - (uVar1 & 1));
  }
  if ((uVar3 & 0x2c) == 0) {
    if ((uVar3 & 2) != 0) {
      if ((uVar1 & 2) == 0) {
        return 1;
      }
      if ((uVar2 & 2) == 0) {
        return 0xffffffff;
      }
      if (param_3 != 0) {
        uVar4 = vdbeCompareMemString(param_1,param_2,param_3,0);
        return uVar4;
      }
    }
    uVar4 = sqlite3BlobCompare();
    return uVar4;
  }
  if ((uVar1 & uVar2 & 0x24) == 0) {
    if ((uVar1 & uVar2 & 8) != 0) {
      if (*param_1 < *param_2) {
        return 0xffffffff;
      }
      return (ulong)(*param_2 < *param_1);
    }
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 & 8) == 0) {
        return 1;
      }
      if ((uVar2 & 0x24) == 0) {
        return 0xffffffff;
      }
      if (*param_1 <= (double)(long)*param_2) {
        return (ulong)-(uint)(*param_1 < (double)(long)*param_2);
      }
      return 1;
    }
    if ((uVar2 & 8) != 0) {
      if (*param_2 <= (double)(long)*param_1) {
        return (ulong)(*param_2 < (double)(long)*param_1);
      }
      return 0xffffffff;
    }
    if ((uVar2 & 0x24) == 0) {
      return 0xffffffff;
    }
  }
  if ((long)*param_1 < (long)*param_2) {
    return 0xffffffff;
  }
  return (ulong)((long)*param_2 < (long)*param_1);
}

