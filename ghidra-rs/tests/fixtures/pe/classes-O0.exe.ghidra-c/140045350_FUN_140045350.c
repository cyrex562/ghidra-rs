
void FUN_140045350(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  lVar3 = param_2[2];
  if (*(char *)(param_1 + 0x18) == '\x01') {
    if ((ulonglong)param_2[3] < lVar3 + 2U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e2U) {
        uVar4 = lVar3 + 0x3e2U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_1400454f8;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x3a3a;
    lVar3 = param_2[2] + 2;
    param_2[2] = lVar3;
  }
  if ((ulonglong)param_2[3] < lVar3 + 6U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e6U) {
      uVar4 = lVar3 + 0x3e6U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_1400454f8;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined2 *)((longlong)pvVar2 + lVar3 + 4) = 0x6574;
  *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x656c6564;
  lVar1 = param_2[2];
  lVar3 = lVar1 + 6;
  param_2[2] = lVar3;
  if (*(char *)(param_1 + 0x19) == '\x01') {
    if ((ulonglong)param_2[3] < lVar1 + 8U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar1 + 1000U) {
        uVar4 = lVar1 + 1000U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_1400454f8;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x5d5b;
    lVar3 = param_2[2] + 2;
    param_2[2] = lVar3;
  }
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
LAB_1400454f8:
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
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x20;
  lVar3 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar3);
  if ((*(byte *)(lVar3 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400454f5. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar3);
  return;
}

