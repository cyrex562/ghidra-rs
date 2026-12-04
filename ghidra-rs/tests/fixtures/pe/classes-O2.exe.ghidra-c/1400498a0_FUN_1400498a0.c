
void FUN_1400498a0(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  lVar2 = param_2[2];
  uVar3 = lVar2 + 1;
  if ((ulonglong)param_2[3] < uVar3) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e1U) {
      uVar3 = lVar2 + 0x3e1U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_14004997e;
    lVar2 = param_2[2];
    uVar3 = lVar2 + 1;
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  param_2[2] = uVar3;
  *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x5b;
  FUN_1400427d0((longlong *)(param_1 + 0x10),param_2,lVar2);
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + -1;
  }
  lVar2 = param_2[2];
  uVar3 = lVar2 + 1;
  if ((ulonglong)param_2[3] < uVar3) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e1U) {
      uVar3 = lVar2 + 0x3e1U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
LAB_14004997e:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = param_2[2];
    uVar3 = lVar2 + 1;
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  param_2[2] = uVar3;
  *(undefined1 *)((longlong)pvVar1 + lVar2) = 0x5d;
  return;
}

