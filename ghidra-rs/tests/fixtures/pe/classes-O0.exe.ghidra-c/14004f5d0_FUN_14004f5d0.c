
void FUN_14004f5d0(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 5U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e5U) {
      uVar4 = lVar3 + 0x3e5U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004f706;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar3 + 4) = 0x77;
  *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x6f726874;
  lVar1 = param_2[2];
  lVar3 = lVar1 + 5;
  param_2[2] = lVar3;
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  uVar4 = lVar1 + 6;
  if ((ulonglong)param_2[3] < uVar4) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar1 + 0x3e6U) {
      uVar4 = lVar1 + 0x3e6U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004f706;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
  FUN_140045220((longlong *)(param_1 + 0x10),param_2,uVar4);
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
LAB_14004f706:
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

