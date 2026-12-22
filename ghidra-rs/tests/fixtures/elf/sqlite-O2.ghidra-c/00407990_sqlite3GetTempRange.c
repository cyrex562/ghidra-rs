
int sqlite3GetTempRange(long param_1,int param_2)

{
  int iVar1;
  byte bVar2;
  
  if (param_2 == 1) {
    if (*(char *)(param_1 + 0x1f) != '\0') {
      bVar2 = *(char *)(param_1 + 0x1f) - 1;
      *(byte *)(param_1 + 0x1f) = bVar2;
      return *(int *)(param_1 + 200 + (ulong)bVar2 * 4);
    }
    iVar1 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x38) = iVar1;
  }
  else {
    if (param_2 <= *(int *)(param_1 + 0x28)) {
      iVar1 = *(int *)(param_1 + 0x2c);
      *(int *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - param_2;
      *(int *)(param_1 + 0x2c) = param_2 + iVar1;
      return iVar1;
    }
    iVar1 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + param_2;
  }
  return iVar1;
}

