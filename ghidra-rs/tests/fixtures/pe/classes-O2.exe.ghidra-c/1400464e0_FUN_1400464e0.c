
void FUN_1400464e0(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  ulonglong uVar2;
  longlong lVar3;
  
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 2U) {
    uVar2 = param_2[3] * 2;
    if (uVar2 <= lVar3 + 0x3e2U) {
      uVar2 = lVar3 + 0x3e2U;
    }
    param_2[3] = uVar2;
    pvVar1 = realloc((void *)param_2[1],uVar2);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_1400465b9;
    lVar3 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined2 *)((longlong)pvVar1 + lVar3) = 0x5d5b;
  lVar3 = param_2[2] + 2;
  param_2[2] = lVar3;
  if (*(char *)(*(longlong *)(param_1 + 0x10) + 8) == '4') {
    FUN_1400461a0(*(longlong *)(param_1 + 0x10),param_2);
    lVar3 = param_2[2];
  }
  if ((ulonglong)param_2[3] < lVar3 + 5U) {
    uVar2 = param_2[3] * 2;
    if (uVar2 <= lVar3 + 0x3e5U) {
      uVar2 = lVar3 + 0x3e5U;
    }
    param_2[3] = uVar2;
    pvVar1 = realloc((void *)param_2[1],uVar2);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
LAB_1400465b9:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar3 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar1 + lVar3 + 4) = 0x7d;
  *(undefined4 *)((longlong)pvVar1 + lVar3) = 0x2e2e2e7b;
  param_2[2] = param_2[2] + 5;
  return;
}

