
void FUN_14004a8f0(longlong param_1,longlong *param_2)

{
  uint uVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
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
    if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
  FUN_1400427d0((longlong *)(param_1 + 0x20),param_2,uVar4);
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
    if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x29;
  if (*(longlong *)(param_1 + 0x10) != 0) {
    (**(code **)(*param_2 + 0x18))(param_2);
  }
  uVar1 = *(uint *)(param_1 + 0x40);
  if ((uVar1 & 1) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 6U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e6U) {
        uVar4 = lVar3 + 0x3e6U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3 + 4) = 0x7473;
    *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x6e6f6320;
    param_2[2] = param_2[2] + 6;
    uVar1 = *(uint *)(param_1 + 0x40);
  }
  if ((uVar1 & 2) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 9U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e9U) {
        uVar4 = lVar3 + 0x3e9U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6c6974616c6f7620;
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x65;
    param_2[2] = param_2[2] + 9;
    uVar1 = *(uint *)(param_1 + 0x40);
  }
  if ((uVar1 & 4) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 9U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e9U) {
        uVar4 = lVar3 + 0x3e9U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6369727473657220;
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x74;
    param_2[2] = param_2[2] + 9;
  }
  if (*(char *)(param_1 + 0x44) == '\x02') {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 3U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e3U) {
        uVar4 = lVar3 + 0x3e3U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 2) = 0x26;
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x2620;
    lVar3 = 3;
LAB_14004abbe:
    param_2[2] = param_2[2] + lVar3;
  }
  else if (*(char *)(param_1 + 0x44) == '\x01') {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 2U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e2U) {
        uVar4 = lVar3 + 0x3e2U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004ac8b;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x2620;
    lVar3 = 2;
    goto LAB_14004abbe;
  }
  lVar3 = *(longlong *)(param_1 + 0x30);
  if (lVar3 != 0) {
    (**(code **)(*param_2 + 0x10))(param_2,lVar3);
    if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
      (**(code **)(*param_2 + 0x18))(param_2,lVar3);
    }
  }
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
LAB_14004ac8b:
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
                    /* WARNING: Could not recover jumptable at 0x00014004ac88. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (**(code **)(*param_2 + 0x18))(param_2,lVar3);
      return;
    }
  }
  return;
}

