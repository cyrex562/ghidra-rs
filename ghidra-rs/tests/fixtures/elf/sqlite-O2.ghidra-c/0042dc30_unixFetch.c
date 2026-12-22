
undefined8 unixFetch(long param_1,long param_2,int param_3,long *param_4)

{
  int iVar1;
  undefined8 uVar2;
  
  *param_4 = 0;
  if (0 < *(long *)(param_1 + 0x60)) {
    if (*(long *)(param_1 + 0x68) == 0) {
      iVar1 = unixMapfile(param_1,0xffffffffffffffff);
      uVar2 = 0x70a;
      if (iVar1 == 0) {
        if (param_3 + param_2 <= *(long *)(param_1 + 0x50)) {
          *param_4 = *(long *)(param_1 + 0x68) + param_2;
          *(int *)(param_1 + 0x4c) = *(int *)(param_1 + 0x4c) + 1;
        }
        uVar2 = 0;
      }
      return uVar2;
    }
    if (param_3 + param_2 <= *(long *)(param_1 + 0x50)) {
      *param_4 = *(long *)(param_1 + 0x68) + param_2;
      *(int *)(param_1 + 0x4c) = *(int *)(param_1 + 0x4c) + 1;
    }
  }
  return 0;
}

