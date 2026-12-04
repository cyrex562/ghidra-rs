
void FUN_140048bf0(longlong param_1,longlong *param_2)

{
  undefined1 uVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  if (*(longlong *)(param_1 + 0x18) != 0) {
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
      if (pvVar2 == (void *)0x0) goto LAB_140048f02;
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
      if (pvVar2 == (void *)0x0) goto LAB_140048f02;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x3e;
    param_2[2] = param_2[2] + 1;
    *(undefined1 *)((longlong)param_2 + 0x2c) = uVar1;
  }
  if (*(longlong *)(param_1 + 0x20) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 10U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3eaU) {
        uVar4 = lVar3 + 0x3eaU;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140048f02;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6572697571657220;
    *(undefined2 *)((longlong)pvVar2 + lVar3 + 8) = 0x2073;
    param_2[2] = param_2[2] + 10;
    lVar3 = *(longlong *)(param_1 + 0x20);
    (**(code **)(*param_2 + 0x10))(param_2,lVar3);
    if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
      (**(code **)(*param_2 + 0x18))(param_2,lVar3);
    }
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 1U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e1U) {
        uVar4 = lVar3 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140048f02;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x20;
    param_2[2] = param_2[2] + 1;
  }
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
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
    if (pvVar2 == (void *)0x0) goto LAB_140048f02;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
  FUN_140045220((longlong *)(param_1 + 0x28),param_2,uVar4);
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
    if (pvVar2 == (void *)0x0) goto LAB_140048f02;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x29;
  if (*(longlong *)(param_1 + 0x38) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 10U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3eaU) {
        uVar4 = lVar3 + 0x3eaU;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) {
LAB_140048f02:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6572697571657220;
    *(undefined2 *)((longlong)pvVar2 + lVar3 + 8) = 0x2073;
    param_2[2] = param_2[2] + 10;
    lVar3 = *(longlong *)(param_1 + 0x38);
    (**(code **)(*param_2 + 0x10))(param_2,lVar3);
    if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
                    /* WARNING: Could not recover jumptable at 0x000140048eff. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (**(code **)(*param_2 + 0x18))(param_2,lVar3);
      return;
    }
  }
  return;
}

