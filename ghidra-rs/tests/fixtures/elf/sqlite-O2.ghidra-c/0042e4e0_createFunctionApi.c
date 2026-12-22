
undefined8
createFunctionApi(long param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,
                 undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                 undefined8 param_9,undefined8 param_10,code *param_11)

{
  char cVar1;
  int iVar2;
  int *piVar3;
  undefined8 uVar4;
  
  if (param_11 == (code *)0x0) {
    iVar2 = sqlite3CreateFunc();
LAB_0042e5a0:
    cVar1 = *(char *)(param_1 + 99);
  }
  else {
    piVar3 = (int *)sqlite3Malloc(0x18);
    if (piVar3 == (int *)0x0) {
      iVar2 = 1;
      sqlite3OomFault(param_1,param_2,param_3,param_4,param_9,param_6);
      (*param_11)(param_5);
      goto LAB_0042e5d4;
    }
    *piVar3 = 0;
    *(code **)(piVar3 + 2) = param_11;
    *(undefined8 *)(piVar3 + 4) = param_5;
    iVar2 = sqlite3CreateFunc(param_1);
    if (*piVar3 != 0) goto LAB_0042e5a0;
    (*param_11)(param_5);
    sqlite3_free(piVar3);
    cVar1 = *(char *)(param_1 + 99);
  }
  if ((cVar1 == '\0') && (iVar2 == 0)) {
    return 0;
  }
LAB_0042e5d4:
  uVar4 = apiHandleError(param_1,iVar2);
  return uVar4;
}

