
undefined8 sqlite3_reset(long *param_1)

{
  int iVar1;
  undefined8 uVar2;
  long lVar3;
  
  if (param_1 != (long *)0x0) {
    lVar3 = *param_1;
    if (0 < param_1[0x18]) {
      invokeProfileCallback(lVar3,param_1);
    }
    iVar1 = sqlite3VdbeReset(param_1);
    *(undefined4 *)(param_1 + 7) = 0;
    *(undefined4 *)((long)param_1 + 0x24) = 0x2df20da3;
    *(undefined2 *)((long)param_1 + 0xca) = 0xff02;
    param_1[8] = 0;
    param_1[6] = -0xffffffff;
    *(undefined4 *)(param_1 + 9) = 0;
    param_1[0xb] = 0;
    if ((iVar1 != 0) || (*(char *)(lVar3 + 99) != '\0')) {
      uVar2 = apiHandleError(lVar3,iVar1);
      return uVar2;
    }
  }
  return 0;
}

