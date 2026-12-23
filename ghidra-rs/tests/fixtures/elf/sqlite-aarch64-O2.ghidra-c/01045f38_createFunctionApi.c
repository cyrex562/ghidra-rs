
undefined8
createFunctionApi(long param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,undefined8 param_10,code *param_11)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined8 uVar4;
  
  if (param_11 == (code *)0x0) {
    iVar1 = sqlite3CreateFunc(param_1);
  }
  else {
    piVar3 = (int *)sqlite3Malloc(0x18);
    if (piVar3 == (int *)0x0) {
      if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
        *(undefined1 *)(param_1 + 99) = 1;
        if (0 < *(int *)(param_1 + 0xdc)) {
          *(undefined4 *)(param_1 + 400) = 1;
        }
        *(undefined2 *)(param_1 + 0x19c) = 0;
        *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
        if (*(long *)(param_1 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
        }
      }
      (*param_11)(param_5);
      iVar1 = 1;
      goto LAB_010460c0;
    }
    *piVar3 = 0;
    *(code **)(piVar3 + 2) = param_11;
    *(undefined8 *)(piVar3 + 4) = param_5;
    iVar1 = sqlite3CreateFunc(param_1,param_2,param_3,param_4,param_5,param_6,param_7,param_8,
                              param_9,param_10,piVar3);
    if (*piVar3 == 0) {
      (*param_11)(param_5);
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(piVar3);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(piVar3);
    }
  }
  if ((iVar1 == 0) && (*(char *)(param_1 + 99) == '\0')) {
    return 0;
  }
LAB_010460c0:
  uVar4 = apiHandleError(param_1,iVar1);
  return uVar4;
}

