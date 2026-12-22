
undefined8 sqlite3ReadSchema(long *param_1)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = *param_1;
  if (*(char *)(lVar1 + 0xc5) != '\0') {
    return 0;
  }
  uVar2 = sqlite3Init(lVar1,param_1 + 1);
  if ((int)uVar2 != 0) {
    *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    *(int *)(param_1 + 3) = (int)uVar2;
    return uVar2;
  }
  if (*(char *)(lVar1 + 0x6b) != '\0') {
    *(uint *)(lVar1 + 0x2c) = *(uint *)(lVar1 + 0x2c) | 0x10;
  }
  return 0;
}

