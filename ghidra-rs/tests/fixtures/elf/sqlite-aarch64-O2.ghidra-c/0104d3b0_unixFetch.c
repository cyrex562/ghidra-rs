
int unixFetch(long param_1,long param_2,int param_3,long *param_4)

{
  int iVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_1 + 0x60);
  *param_4 = 0;
  if (0 < lVar2) {
    if (*(long *)(param_1 + 0x68) == 0) {
      iVar1 = unixMapfile(param_1,0xffffffffffffffff);
      if (iVar1 != 0) {
        return iVar1;
      }
    }
    if (param_2 + param_3 <= *(long *)(param_1 + 0x50)) {
      iVar1 = *(int *)(param_1 + 0x4c);
      *param_4 = *(long *)(param_1 + 0x68) + param_2;
      *(int *)(param_1 + 0x4c) = iVar1 + 1;
      return 0;
    }
  }
  return 0;
}

