
void FUN_14004ad50(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  undefined **local_30;
  undefined2 local_28;
  undefined1 local_26;
  undefined8 local_20;
  
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 9U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e9U) {
      uVar4 = lVar3 + 0x3e9U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004aea7;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x2e2e666f657a6973;
  *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x2e;
  lVar1 = param_2[2];
  lVar3 = lVar1 + 9;
  param_2[2] = lVar3;
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  uVar4 = lVar1 + 10;
  if ((ulonglong)param_2[3] < uVar4) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar1 + 0x3eaU) {
      uVar4 = lVar1 + 0x3eaU;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004aea7;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
  local_20 = *(undefined8 *)(param_1 + 0x10);
  local_28 = 0x402a;
  local_26 = 5;
  local_30 = &PTR_FUN_140065ca8;
  FUN_140049910((longlong)&local_30,param_2);
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + -1;
  }
  lVar3 = param_2[2];
  uVar4 = lVar3 + 1;
  if ((ulonglong)param_2[3] < uVar4) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e1U) {
      uVar4 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) {
LAB_14004aea7:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x29;
  return;
}

