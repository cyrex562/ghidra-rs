
void FUN_1400459e0(longlong param_1,longlong *param_2)

{
  char cVar1;
  undefined8 *puVar2;
  longlong lVar3;
  ulonglong uVar4;
  void *pvVar5;
  ulonglong _NewSize;
  ulonglong uVar6;
  longlong lVar7;
  
  uVar6 = *(ulonglong *)(param_1 + 0x18);
  lVar7 = param_2[2];
  if (uVar6 != 0) {
    puVar2 = *(undefined8 **)(param_1 + 0x10);
    if ((ulonglong)param_2[3] < lVar7 + uVar6) {
      uVar4 = lVar7 + uVar6 + 0x3e0;
      _NewSize = param_2[3] * 2;
      if (_NewSize <= uVar4) {
        _NewSize = uVar4;
      }
      param_2[3] = _NewSize;
      pvVar5 = realloc((void *)param_2[1],_NewSize);
      param_2[1] = (longlong)pvVar5;
      if (pvVar5 == (void *)0x0) goto LAB_140045be3;
      lVar7 = param_2[2];
    }
    else {
      pvVar5 = (void *)param_2[1];
    }
    FUN_140012c40((undefined8 *)(lVar7 + (longlong)pvVar5),puVar2,uVar6);
    lVar7 = uVar6 + param_2[2];
    param_2[2] = lVar7;
  }
  cVar1 = *(char *)((longlong)param_2 + 0x2c);
  *(undefined1 *)((longlong)param_2 + 0x2c) = 1;
  if ((ulonglong)param_2[3] < lVar7 + 1U) {
    uVar6 = param_2[3] * 2;
    if (uVar6 <= lVar7 + 0x3e1U) {
      uVar6 = lVar7 + 0x3e1U;
    }
    param_2[3] = uVar6;
    pvVar5 = realloc((void *)param_2[1],uVar6);
    param_2[1] = (longlong)pvVar5;
    if (pvVar5 == (void *)0x0) goto LAB_140045be3;
    lVar7 = param_2[2];
  }
  else {
    pvVar5 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar5 + lVar7) = 0x3c;
  param_2[2] = param_2[2] + 1;
  (**(code **)(*param_2 + 0x10))(param_2,*(undefined8 *)(param_1 + 0x20));
  lVar7 = param_2[2];
  if ((ulonglong)param_2[3] < lVar7 + 1U) {
    uVar6 = param_2[3] * 2;
    if (uVar6 <= lVar7 + 0x3e1U) {
      uVar6 = lVar7 + 0x3e1U;
    }
    param_2[3] = uVar6;
    pvVar5 = realloc((void *)param_2[1],uVar6);
    param_2[1] = (longlong)pvVar5;
    if (pvVar5 == (void *)0x0) goto LAB_140045be3;
    lVar7 = param_2[2];
  }
  else {
    pvVar5 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar5 + lVar7) = 0x3e;
  lVar3 = param_2[2];
  lVar7 = lVar3 + 1;
  param_2[2] = lVar7;
  *(char *)((longlong)param_2 + 0x2c) = cVar1;
  if (cVar1 != '\0') {
    *(int *)(param_2 + 5) = (int)param_2[5] + 1;
  }
  uVar6 = lVar3 + 2;
  if ((ulonglong)param_2[3] < uVar6) {
    uVar6 = param_2[3] * 2;
    if (uVar6 <= lVar3 + 0x3e2U) {
      uVar6 = lVar3 + 0x3e2U;
    }
    param_2[3] = uVar6;
    pvVar5 = realloc((void *)param_2[1],uVar6);
    param_2[1] = (longlong)pvVar5;
    if (pvVar5 == (void *)0x0) goto LAB_140045be3;
    lVar7 = param_2[2];
    uVar6 = lVar7 + 1;
  }
  else {
    pvVar5 = (void *)param_2[1];
  }
  param_2[2] = uVar6;
  *(undefined1 *)((longlong)pvVar5 + lVar7) = 0x28;
  FUN_140044960(*(longlong *)(param_1 + 0x28),param_2,(uint)CONCAT71((int7)(uVar6 >> 8),0x13),0);
  if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
    *(int *)(param_2 + 5) = (int)param_2[5] + -1;
  }
  lVar7 = param_2[2];
  uVar6 = lVar7 + 1;
  if ((ulonglong)param_2[3] < uVar6) {
    uVar6 = param_2[3] * 2;
    if (uVar6 <= lVar7 + 0x3e1U) {
      uVar6 = lVar7 + 0x3e1U;
    }
    param_2[3] = uVar6;
    pvVar5 = realloc((void *)param_2[1],uVar6);
    param_2[1] = (longlong)pvVar5;
    if (pvVar5 == (void *)0x0) {
LAB_140045be3:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar7 = param_2[2];
    uVar6 = lVar7 + 1;
  }
  else {
    pvVar5 = (void *)param_2[1];
  }
  param_2[2] = uVar6;
  *(undefined1 *)((longlong)pvVar5 + lVar7) = 0x29;
  return;
}

