
void FUN_140050230(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  lVar3 = param_2[2];
  if (*(char *)(param_1 + 0x18) == '\0') {
    if ((ulonglong)param_2[3] < lVar3 + 9U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e9U) {
        uVar4 = lVar3 + 0x3e9U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_1400503d3;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x64656e6769736e75;
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x20;
    lVar3 = param_2[2] + 9;
    param_2[2] = lVar3;
  }
  if ((ulonglong)param_2[3] < lVar3 + 7U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 999U) {
      uVar4 = lVar3 + 999U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_1400503d3;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined4 *)((longlong)pvVar2 + lVar3 + 3) = 0x746e4974;
  *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x7469425f;
  lVar1 = param_2[2];
  lVar3 = lVar1 + 7;
  param_2[2] = lVar3;
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  uVar4 = lVar1 + 8;
  if ((ulonglong)param_2[3] < uVar4) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar1 + 1000U) {
      uVar4 = lVar1 + 1000U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_1400503d3;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
  FUN_140044960(*(longlong *)(param_1 + 0x10),param_2,(uint)CONCAT71((int7)(uVar4 >> 8),0x13),0);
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
LAB_1400503d3:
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

