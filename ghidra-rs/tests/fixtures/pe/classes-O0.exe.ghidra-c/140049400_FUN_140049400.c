
void FUN_140049400(longlong param_1,longlong *param_2)

{
  char cVar1;
  longlong lVar2;
  undefined8 *puVar3;
  void *pvVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong *local_38;
  longlong local_30;
  
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  lVar6 = param_2[2];
  uVar7 = lVar6 + 1;
  local_38 = param_2;
  local_30 = param_1;
  if ((ulonglong)param_2[3] < uVar7) {
    uVar7 = param_2[3] * 2;
    if (uVar7 <= lVar6 + 0x3e1U) {
      uVar7 = lVar6 + 0x3e1U;
    }
    param_2[3] = uVar7;
    pvVar4 = realloc((void *)param_2[1],uVar7);
    param_2[1] = (longlong)pvVar4;
    if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
    lVar6 = param_2[2];
    uVar7 = lVar6 + 1;
  }
  else {
    pvVar4 = (void *)param_2[1];
  }
  param_2[2] = uVar7;
  *(undefined1 *)((longlong)pvVar4 + lVar6) = 0x28;
  if ((*(longlong *)(param_1 + 0x18) == 0 & *(byte *)(param_1 + 0x30)) == 1) {
    lVar6 = param_2[2];
  }
  else {
    if (*(byte *)(param_1 + 0x30) == 0) {
      FUN_1400497d0((longlong *)&local_38);
    }
    else {
      FUN_140044960(*(longlong *)(param_1 + 0x18),param_2,(uint)CONCAT71((int7)(uVar7 >> 8),3),1);
    }
    lVar6 = param_2[2];
    if ((ulonglong)param_2[3] < lVar6 + 1U) {
      uVar7 = param_2[3] * 2;
      if (uVar7 <= lVar6 + 0x3e1U) {
        uVar7 = lVar6 + 0x3e1U;
      }
      param_2[3] = uVar7;
      pvVar4 = realloc((void *)param_2[1],uVar7);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
      lVar6 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar6) = 0x20;
    lVar6 = param_2[2] + 1;
    param_2[2] = lVar6;
    uVar7 = *(ulonglong *)(param_1 + 0x28);
    if (uVar7 != 0) {
      puVar3 = *(undefined8 **)(param_1 + 0x20);
      if ((ulonglong)param_2[3] < lVar6 + uVar7) {
        uVar5 = lVar6 + uVar7 + 0x3e0;
        uVar8 = param_2[3] * 2;
        if (uVar8 <= uVar5) {
          uVar8 = uVar5;
        }
        param_2[3] = uVar8;
        pvVar4 = realloc((void *)param_2[1],uVar8);
        param_2[1] = (longlong)pvVar4;
        if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
        lVar6 = param_2[2];
      }
      else {
        pvVar4 = (void *)param_2[1];
      }
      FUN_140012c40((undefined8 *)(lVar6 + (longlong)pvVar4),puVar3,uVar7);
      lVar6 = uVar7 + param_2[2];
      param_2[2] = lVar6;
    }
    if ((ulonglong)param_2[3] < lVar6 + 1U) {
      uVar7 = param_2[3] * 2;
      if (uVar7 <= lVar6 + 0x3e1U) {
        uVar7 = lVar6 + 0x3e1U;
      }
      param_2[3] = uVar7;
      pvVar4 = realloc((void *)param_2[1],uVar7);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
      lVar6 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar6) = 0x20;
    lVar6 = param_2[2] + 1;
    param_2[2] = lVar6;
  }
  if ((ulonglong)param_2[3] < lVar6 + 3U) {
    uVar7 = param_2[3] * 2;
    if (uVar7 <= lVar6 + 0x3e3U) {
      uVar7 = lVar6 + 0x3e3U;
    }
    param_2[3] = uVar7;
    pvVar4 = realloc((void *)param_2[1],uVar7);
    param_2[1] = (longlong)pvVar4;
    if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
    lVar6 = param_2[2];
  }
  else {
    pvVar4 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar4 + lVar6 + 2) = 0x2e;
  *(undefined2 *)((longlong)pvVar4 + lVar6) = 0x2e2e;
  lVar2 = param_2[2];
  lVar6 = lVar2 + 3;
  param_2[2] = lVar6;
  if ((*(char *)(param_1 + 0x30) == '\0') && (*(longlong *)(param_1 + 0x18) == 0)) {
LAB_14004973f:
    cVar1 = *(char *)((longlong)param_2 + 0x2c);
  }
  else {
    uVar7 = lVar2 + 4;
    if ((ulonglong)param_2[3] < uVar7) {
      uVar8 = param_2[3] * 2;
      if (uVar8 <= lVar2 + 0x3e4U) {
        uVar8 = lVar2 + 0x3e4U;
      }
      param_2[3] = uVar8;
      pvVar4 = realloc((void *)param_2[1],uVar8);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
      lVar6 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar6) = 0x20;
    lVar6 = param_2[2] + 1;
    param_2[2] = lVar6;
    uVar8 = *(ulonglong *)(param_1 + 0x28);
    if (uVar8 != 0) {
      puVar3 = *(undefined8 **)(param_1 + 0x20);
      if ((ulonglong)param_2[3] < lVar6 + uVar8) {
        uVar5 = lVar6 + uVar8 + 0x3e0;
        uVar7 = param_2[3] * 2;
        if (uVar7 <= uVar5) {
          uVar7 = uVar5;
        }
        param_2[3] = uVar7;
        pvVar4 = realloc((void *)param_2[1],uVar7);
        param_2[1] = (longlong)pvVar4;
        if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
        lVar6 = param_2[2];
      }
      else {
        pvVar4 = (void *)param_2[1];
      }
      uVar7 = uVar8;
      FUN_140012c40((undefined8 *)(lVar6 + (longlong)pvVar4),puVar3,uVar8);
      lVar6 = uVar8 + param_2[2];
      param_2[2] = lVar6;
    }
    if ((ulonglong)param_2[3] < lVar6 + 1U) {
      uVar8 = param_2[3] * 2;
      if (uVar8 <= lVar6 + 0x3e1U) {
        uVar8 = lVar6 + 0x3e1U;
      }
      param_2[3] = uVar8;
      pvVar4 = realloc((void *)param_2[1],uVar8);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400497bc;
      lVar6 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar6) = 0x20;
    param_2[2] = param_2[2] + 1;
    if (*(char *)(param_1 + 0x30) == '\x01') {
      FUN_1400497d0((longlong *)&local_38);
      goto LAB_14004973f;
    }
    FUN_140044960(*(longlong *)(param_1 + 0x18),param_2,(uint)CONCAT71((int7)(uVar7 >> 8),3),1);
    cVar1 = *(char *)((longlong)param_2 + 0x2c);
  }
  if (cVar1 == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + -1;
  }
  lVar6 = param_2[2];
  uVar7 = lVar6 + 1;
  if ((ulonglong)param_2[3] < uVar7) {
    uVar7 = param_2[3] * 2;
    if (uVar7 <= lVar6 + 0x3e1U) {
      uVar7 = lVar6 + 0x3e1U;
    }
    param_2[3] = uVar7;
    pvVar4 = realloc((void *)param_2[1],uVar7);
    param_2[1] = (longlong)pvVar4;
    if (pvVar4 == (void *)0x0) {
LAB_1400497bc:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar6 = param_2[2];
    uVar7 = lVar6 + 1;
  }
  else {
    pvVar4 = (void *)param_2[1];
  }
  param_2[2] = uVar7;
  *(undefined1 *)((longlong)pvVar4 + lVar6) = 0x29;
  return;
}

