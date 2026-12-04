
void FUN_140047ca0(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  void *pvVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  
  lVar4 = param_2[2];
  if ((ulonglong)param_2[3] < lVar4 + 8U) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 1000U) {
      uVar5 = lVar4 + 1000U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
    lVar4 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar3 + lVar4) = 0x7365726975716572;
  lVar1 = param_2[2];
  lVar4 = lVar1 + 8;
  param_2[2] = lVar4;
  if (*(longlong *)(param_1 + 0x18) != 0) {
    uVar5 = lVar1 + 9;
    if ((ulonglong)param_2[3] < uVar5) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar1 + 0x3e9U) {
        uVar5 = lVar1 + 0x3e9U;
      }
      param_2[3] = uVar5;
      pvVar3 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
      lVar4 = param_2[2];
      uVar5 = lVar4 + 1;
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    param_2[2] = uVar5;
    *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x20;
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + 1;
    }
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
    if ((ulonglong)param_2[3] < uVar5) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar4 + 0x3e1U) {
        uVar5 = lVar4 + 0x3e1U;
      }
      param_2[3] = uVar5;
      pvVar3 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
      lVar4 = param_2[2];
      uVar5 = lVar4 + 1;
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    param_2[2] = uVar5;
    *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x28;
    FUN_1400427d0((longlong *)(param_1 + 0x10),param_2,lVar4);
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + -1;
    }
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
    if ((ulonglong)param_2[3] < uVar5) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar4 + 0x3e1U) {
        uVar5 = lVar4 + 0x3e1U;
      }
      param_2[3] = uVar5;
      pvVar3 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
      lVar4 = param_2[2];
      uVar5 = lVar4 + 1;
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    param_2[2] = uVar5;
    *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x29;
    lVar4 = param_2[2];
  }
  uVar5 = lVar4 + 1;
  if ((ulonglong)param_2[3] < uVar5) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x20;
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  lVar4 = param_2[2];
  uVar5 = lVar4 + 1;
  if ((ulonglong)param_2[3] < uVar5) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x7b;
  lVar4 = *(longlong *)(param_1 + 0x28);
  if (lVar4 != 0) {
    lVar1 = *(longlong *)(param_1 + 0x20);
    lVar6 = 0;
    do {
      lVar2 = *(longlong *)(lVar1 + lVar6);
      (**(code **)(*param_2 + 0x10))(param_2,lVar2);
      if ((*(byte *)(lVar2 + 9) & 0xc0) != 0x40) {
        (**(code **)(*param_2 + 0x18))(param_2,lVar2);
      }
      lVar6 = lVar6 + 8;
    } while (lVar4 * 8 != lVar6);
  }
  lVar4 = param_2[2];
  uVar5 = lVar4 + 1;
  if ((ulonglong)param_2[3] < uVar5) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_140047fe4;
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x20;
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + -1;
  }
  lVar4 = param_2[2];
  uVar5 = lVar4 + 1;
  if ((ulonglong)param_2[3] < uVar5) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_140047fe4:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x7d;
  return;
}

