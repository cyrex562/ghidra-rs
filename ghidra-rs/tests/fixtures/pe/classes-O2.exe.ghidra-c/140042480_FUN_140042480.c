
void FUN_140042480(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  lVar3 = param_2[2];
  if (*(char *)(param_1 + 0x38) == '\x01') {
    if ((ulonglong)param_2[3] < lVar3 + 2U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e2U) {
        uVar4 = lVar3 + 0x3e2U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x3a3a;
    lVar3 = param_2[2] + 2;
    param_2[2] = lVar3;
  }
  if ((ulonglong)param_2[3] < lVar3 + 3U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e3U) {
      uVar4 = lVar3 + 0x3e3U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar3 + 2) = 0x77;
  *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x656e;
  lVar1 = param_2[2];
  lVar3 = lVar1 + 3;
  param_2[2] = lVar3;
  if (*(char *)(param_1 + 0x39) == '\x01') {
    if ((ulonglong)param_2[3] < lVar1 + 5U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar1 + 0x3e5U) {
        uVar4 = lVar1 + 0x3e5U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x5d5b;
    lVar3 = param_2[2] + 2;
    param_2[2] = lVar3;
  }
  if (*(longlong *)(param_1 + 0x18) != 0) {
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + 1;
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
      if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
    FUN_1400427d0((longlong *)(param_1 + 0x10),param_2,lVar3);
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
      if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x29;
    lVar3 = param_2[2];
  }
  if ((ulonglong)param_2[3] < lVar3 + 1U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e1U) {
      uVar4 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x20;
  param_2[2] = param_2[2] + 1;
  lVar3 = *(longlong *)(param_1 + 0x20);
  (**(code **)(*param_2 + 0x10))(param_2,lVar3);
  if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar3);
  }
  if (*(longlong *)(param_1 + 0x30) != 0) {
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
      if (pvVar2 == (void *)0x0) goto LAB_1400427bd;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x28;
    FUN_1400427d0((longlong *)(param_1 + 0x28),param_2,uVar4);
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
LAB_1400427bd:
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
  }
  return;
}

