
int FUN_140078720(longlong param_1,int param_2)

{
  byte bVar1;
  int iVar2;
  
  if (param_2 != 1) {
    if (*(int *)(param_1 + 0x28) < param_2) {
      iVar2 = *(int *)(param_1 + 0x38);
      *(int *)(param_1 + 0x38) = param_2 + iVar2;
      return iVar2 + 1;
    }
    iVar2 = *(int *)(param_1 + 0x2c);
    *(int *)(param_1 + 0x2c) = param_2 + iVar2;
    *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - param_2;
    return iVar2;
  }
  if (*(char *)(param_1 + 0x1f) == '\0') {
    iVar2 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x38) = iVar2;
    return iVar2;
  }
  bVar1 = *(char *)(param_1 + 0x1f) - 1;
  *(byte *)(param_1 + 0x1f) = bVar1;
  return *(int *)(param_1 + 200 + (ulonglong)bVar1 * 4);
}

