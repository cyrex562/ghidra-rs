
undefined8 memdbLock(long param_1,int param_2)

{
  long lVar1;
  int iVar2;
  
  iVar2 = *(int *)(param_1 + 0x10);
  if (param_2 == iVar2) {
    return 0;
  }
  lVar1 = *(long *)(param_1 + 8);
  if (param_2 < 2) {
    if (param_2 == 1) {
      if (1 < iVar2) {
        *(undefined4 *)(param_1 + 0x10) = 1;
        *(undefined4 *)(lVar1 + 0x34) = 0;
        return 0;
      }
      if (*(int *)(lVar1 + 0x34) != 0) {
        return 5;
      }
      iVar2 = *(int *)(lVar1 + 0x30) + 1;
    }
    else {
      if (1 < iVar2) {
        *(undefined4 *)(lVar1 + 0x34) = 0;
      }
      iVar2 = *(int *)(lVar1 + 0x30) + -1;
    }
    *(int *)(lVar1 + 0x30) = iVar2;
  }
  else {
    if ((*(byte *)(lVar1 + 0x2c) >> 2 & 1) != 0) {
      return 8;
    }
    if (iVar2 < 2) {
      if (*(int *)(lVar1 + 0x34) == 0) {
        *(int *)(param_1 + 0x10) = param_2;
        *(undefined4 *)(lVar1 + 0x34) = 1;
        return 0;
      }
      return 5;
    }
  }
  *(int *)(param_1 + 0x10) = param_2;
  return 0;
}

