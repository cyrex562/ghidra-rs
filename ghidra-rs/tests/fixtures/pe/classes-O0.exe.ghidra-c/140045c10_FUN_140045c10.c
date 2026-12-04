
void FUN_140045c10(longlong param_1,longlong *param_2)

{
  undefined8 *puVar1;
  ulonglong uVar2;
  void *pvVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar5 = *(ulonglong *)(param_1 + 0x18);
  if (uVar5 != 0) {
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    lVar4 = param_2[2];
    if ((ulonglong)param_2[3] < lVar4 + uVar5) {
      uVar2 = lVar4 + uVar5 + 0x3e0;
      uVar6 = param_2[3] * 2;
      if (uVar6 <= uVar2) {
        uVar6 = uVar2;
      }
      param_2[3] = uVar6;
      pvVar3 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_140045dd2;
      lVar4 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    FUN_140012c40((undefined8 *)(lVar4 + (longlong)pvVar3),puVar1,uVar5);
    param_2[2] = param_2[2] + uVar5;
  }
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
    if (pvVar3 == (void *)0x0) goto LAB_140045dd2;
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x28;
  lVar4 = *(longlong *)(param_1 + 0x20);
  (**(code **)(*param_2 + 0x10))(param_2,lVar4);
  if ((*(byte *)(lVar4 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar4);
  }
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
    if (pvVar3 == (void *)0x0) goto LAB_140045dd2;
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x29;
  uVar5 = *(ulonglong *)(param_1 + 0x30);
  if (uVar5 != 0) {
    puVar1 = *(undefined8 **)(param_1 + 0x28);
    lVar4 = param_2[2];
    if ((ulonglong)param_2[3] < lVar4 + uVar5) {
      uVar2 = lVar4 + uVar5 + 0x3e0;
      uVar6 = param_2[3] * 2;
      if (uVar6 <= uVar2) {
        uVar6 = uVar2;
      }
      param_2[3] = uVar6;
      pvVar3 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) {
LAB_140045dd2:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar4 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    FUN_140012c40((undefined8 *)(lVar4 + (longlong)pvVar3),puVar1,uVar5);
    param_2[2] = param_2[2] + uVar5;
  }
  return;
}

