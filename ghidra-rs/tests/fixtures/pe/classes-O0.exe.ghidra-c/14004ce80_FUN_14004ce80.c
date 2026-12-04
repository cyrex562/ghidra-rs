
void FUN_14004ce80(longlong param_1,longlong *param_2)

{
  undefined1 uVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  uVar1 = *(undefined1 *)((longlong)param_2 + 0x2c);
  *(undefined1 *)((longlong)param_2 + 0x2c) = 1;
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 1U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e1U) {
      uVar4 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004cf4d;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x3c;
  param_2[2] = param_2[2] + 1;
  FUN_140045220((longlong *)(param_1 + 0x10),param_2,lVar3);
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 1U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e1U) {
      uVar4 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) {
LAB_14004cf4d:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x3e;
  param_2[2] = param_2[2] + 1;
  *(undefined1 *)((longlong)param_2 + 0x2c) = uVar1;
  return;
}

