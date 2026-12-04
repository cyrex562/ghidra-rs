
void FUN_14004acb0(longlong param_1,longlong *param_2)

{
  undefined8 *puVar1;
  void *pvVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong _NewSize;
  ulonglong uVar5;
  
  lVar4 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar4);
  if ((*(byte *)(lVar4 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar4);
  }
  lVar4 = param_2[2];
  if ((ulonglong)param_2[3] < lVar4 + 2U) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e2U) {
      uVar5 = lVar4 + 0x3e2U;
    }
    param_2[3] = uVar5;
    pvVar2 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004adf4;
    lVar4 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined2 *)((longlong)pvVar2 + lVar4) = 0x2820;
  lVar4 = param_2[2] + 2;
  param_2[2] = lVar4;
  uVar5 = *(ulonglong *)(param_1 + 0x20);
  if (uVar5 != 0) {
    puVar1 = *(undefined8 **)(param_1 + 0x18);
    if ((ulonglong)param_2[3] < lVar4 + uVar5) {
      uVar3 = lVar4 + uVar5 + 0x3e0;
      _NewSize = param_2[3] * 2;
      if (_NewSize <= uVar3) {
        _NewSize = uVar3;
      }
      param_2[3] = _NewSize;
      pvVar2 = realloc((void *)param_2[1],_NewSize);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004adf4;
      lVar4 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    FUN_140010230((undefined8 *)(lVar4 + (longlong)pvVar2),puVar1,uVar5);
    lVar4 = uVar5 + param_2[2];
    param_2[2] = lVar4;
  }
  if ((ulonglong)param_2[3] < lVar4 + 1U) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar2 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) {
LAB_14004adf4:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar4 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar4) = 0x29;
  param_2[2] = param_2[2] + 1;
  return;
}

