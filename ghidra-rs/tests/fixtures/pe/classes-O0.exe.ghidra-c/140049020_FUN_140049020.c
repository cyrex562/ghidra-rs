
void FUN_140049020(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar5;
  undefined8 *puVar4;
  ulonglong uVar6;
  ulonglong uVar7;
  char *pcVar8;
  
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  lVar3 = param_2[2];
  uVar7 = lVar3 + 1;
  if ((ulonglong)param_2[3] < uVar7) {
    uVar7 = param_2[3] * 2;
    if (uVar7 <= lVar3 + 0x3e1U) {
      uVar7 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar7;
    pvVar1 = realloc((void *)param_2[1],uVar7);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_140049241;
    lVar3 = param_2[2];
    uVar7 = lVar3 + 1;
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  param_2[2] = uVar7;
  *(undefined1 *)((longlong)pvVar1 + lVar3) = 0x28;
  lVar3 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar3);
  if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar3);
  }
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + -1;
  }
  lVar3 = param_2[2];
  uVar7 = lVar3 + 1;
  if ((ulonglong)param_2[3] < uVar7) {
    uVar7 = param_2[3] * 2;
    if (uVar7 <= lVar3 + 0x3e1U) {
      uVar7 = lVar3 + 0x3e1U;
    }
    param_2[3] = uVar7;
    pvVar1 = realloc((void *)param_2[1],uVar7);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_140049241;
    lVar3 = param_2[2];
    uVar7 = lVar3 + 1;
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  param_2[2] = uVar7;
  *(undefined1 *)((longlong)pvVar1 + lVar3) = 0x29;
  pcVar8 = *(char **)(param_1 + 0x18);
  if (*pcVar8 == 'n') {
    lVar3 = param_2[2];
    uVar7 = lVar3 + 1;
    if ((ulonglong)param_2[3] < uVar7) {
      uVar7 = param_2[3] * 2;
      if (uVar7 <= lVar3 + 0x3e1U) {
        uVar7 = lVar3 + 0x3e1U;
      }
      param_2[3] = uVar7;
      pvVar1 = realloc((void *)param_2[1],uVar7);
      param_2[1] = (longlong)pvVar1;
      if (pvVar1 == (void *)0x0) goto LAB_140049241;
      lVar3 = param_2[2];
      uVar7 = lVar3 + 1;
    }
    else {
      pvVar1 = (void *)param_2[1];
    }
    param_2[2] = uVar7;
    *(undefined1 *)((longlong)pvVar1 + lVar3) = 0x2d;
    uVar7 = *(longlong *)(param_1 + 0x20) - 1;
    if (uVar7 == 0) {
      return;
    }
    lVar3 = *(longlong *)(param_1 + 0x18);
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + uVar7) {
      uVar2 = lVar5 + uVar7 + 0x3e0;
      uVar6 = param_2[3] * 2;
      if (uVar6 <= uVar2) {
        uVar6 = uVar2;
      }
      param_2[3] = uVar6;
      pvVar1 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar1;
      if (pvVar1 == (void *)0x0) {
LAB_140049241:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar5 = param_2[2];
    }
    else {
      pvVar1 = (void *)param_2[1];
    }
    puVar4 = (undefined8 *)(lVar5 + (longlong)pvVar1);
    pcVar8 = (char *)(lVar3 + 1);
  }
  else {
    uVar7 = *(ulonglong *)(param_1 + 0x20);
    if (uVar7 == 0) {
      return;
    }
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + uVar7) {
      uVar2 = lVar3 + uVar7 + 0x3e0;
      uVar6 = param_2[3] * 2;
      if (uVar6 <= uVar2) {
        uVar6 = uVar2;
      }
      param_2[3] = uVar6;
      pvVar1 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar1;
      if (pvVar1 == (void *)0x0) goto LAB_140049241;
      lVar3 = param_2[2];
    }
    else {
      pvVar1 = (void *)param_2[1];
    }
    puVar4 = (undefined8 *)(lVar3 + (longlong)pvVar1);
  }
  FUN_140012c40(puVar4,(undefined8 *)pcVar8,uVar7);
  param_2[2] = param_2[2] + uVar7;
  return;
}

