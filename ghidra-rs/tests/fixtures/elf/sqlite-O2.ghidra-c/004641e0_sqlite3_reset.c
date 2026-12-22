
undefined8 sqlite3_reset(long *param_1)

{
  long lVar1;
  int iVar2;
  undefined8 uVar3;
  
  if (param_1 == (long *)0x0) {
    return 0;
  }
  lVar1 = *param_1;
  if (0 < param_1[0x18]) {
    invokeProfileCallback(lVar1,param_1);
  }
  iVar2 = sqlite3VdbeReset(param_1);
  *(undefined4 *)((long)param_1 + 0x24) = 0x2df20da3;
  param_1[8] = 0;
  *(undefined8 *)((long)param_1 + 0x34) = 0xffffffff;
  *(undefined4 *)(param_1 + 6) = 1;
  *(undefined2 *)((long)param_1 + 0xca) = 0xff02;
  *(undefined4 *)(param_1 + 9) = 0;
  param_1[0xb] = 0;
  if ((*(char *)(lVar1 + 99) == '\0') && (iVar2 == 0)) {
    return 0;
  }
  uVar3 = apiHandleError(lVar1,iVar2);
  return uVar3;
}

