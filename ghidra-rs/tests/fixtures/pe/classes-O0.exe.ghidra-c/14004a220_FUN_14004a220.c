
void FUN_14004a220(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 1U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e1U) {
      uVar4 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004a4ba;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x20;
  lVar1 = param_2[2];
  lVar3 = lVar1 + 1;
  param_2[2] = lVar3;
  if ((*(char *)(param_1 + 0x18) != '\0') || (*(longlong *)(param_1 + 0x20) != 0)) {
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + 1;
    }
    uVar4 = lVar1 + 2;
    if ((ulonglong)param_2[3] < uVar4) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar1 + 0x3e2U) {
        uVar4 = lVar1 + 0x3e2U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004a4ba;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x7b;
  }
  lVar3 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar3);
  if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar3);
  }
  if ((*(char *)(param_1 + 0x18) != '\0') || (*(longlong *)(param_1 + 0x20) != 0)) {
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
      if (pvVar2 == (void *)0x0) goto LAB_14004a4ba;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x7d;
    if (*(char *)(param_1 + 0x18) == '\x01') {
      lVar3 = param_2[2];
      if ((ulonglong)param_2[3] < lVar3 + 9U) {
        uVar4 = param_2[3] * 2;
        if (uVar4 <= lVar3 + 0x3e9U) {
          uVar4 = lVar3 + 0x3e9U;
        }
        param_2[3] = uVar4;
        pvVar2 = realloc((void *)param_2[1],uVar4);
        param_2[1] = (longlong)pvVar2;
        if (pvVar2 == (void *)0x0) goto LAB_14004a4ba;
        lVar3 = param_2[2];
      }
      else {
        pvVar2 = (void *)param_2[1];
      }
      *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x70656378656f6e20;
      *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x74;
      param_2[2] = param_2[2] + 9;
    }
    if (*(longlong *)(param_1 + 0x20) != 0) {
      lVar3 = param_2[2];
      if ((ulonglong)param_2[3] < lVar3 + 4U) {
        uVar4 = param_2[3] * 2;
        if (uVar4 <= lVar3 + 0x3e4U) {
          uVar4 = lVar3 + 0x3e4U;
        }
        param_2[3] = uVar4;
        pvVar2 = realloc((void *)param_2[1],uVar4);
        param_2[1] = (longlong)pvVar2;
        if (pvVar2 == (void *)0x0) goto LAB_14004a4ba;
        lVar3 = param_2[2];
      }
      else {
        pvVar2 = (void *)param_2[1];
      }
      *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x203e2d20;
      param_2[2] = param_2[2] + 4;
      lVar3 = *(longlong *)(param_1 + 0x20);
      (**(code **)(*param_2 + 0x10))(param_2,lVar3);
      if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
        (**(code **)(*param_2 + 0x18))(param_2,lVar3);
      }
    }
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
LAB_14004a4ba:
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
  *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x3b;
  return;
}

