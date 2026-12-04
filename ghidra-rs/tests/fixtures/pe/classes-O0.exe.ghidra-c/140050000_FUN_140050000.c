
void FUN_140050000(longlong param_1,longlong *param_2)

{
  undefined8 *puVar1;
  ulonglong uVar2;
  void *pvVar3;
  ulonglong _NewSize;
  ulonglong uVar4;
  longlong lVar5;
  
  uVar4 = *(ulonglong *)(param_1 + 0x18);
  lVar5 = param_2[2];
  if (uVar4 != 0) {
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    if ((ulonglong)param_2[3] < lVar5 + uVar4) {
      uVar2 = lVar5 + uVar4 + 0x3e0;
      _NewSize = param_2[3] * 2;
      if (_NewSize <= uVar2) {
        _NewSize = uVar2;
      }
      param_2[3] = _NewSize;
      pvVar3 = realloc((void *)param_2[1],_NewSize);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14005014d;
      lVar5 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    FUN_140012c40((undefined8 *)(lVar5 + (longlong)pvVar3),puVar1,uVar4);
    lVar5 = uVar4 + param_2[2];
    param_2[2] = lVar5;
  }
  uVar4 = lVar5 + 1;
  if ((ulonglong)param_2[3] < uVar4) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar5 + 0x3e1U) {
      uVar4 = lVar5 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar3 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_14005014d;
    lVar5 = param_2[2];
    uVar4 = lVar5 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x28;
  lVar5 = *(longlong *)(param_1 + 0x20);
  (**(code **)(*param_2 + 0x10))(param_2,lVar5);
  if ((*(byte *)(lVar5 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar5);
  }
  lVar5 = param_2[2];
  uVar4 = lVar5 + 1;
  if ((ulonglong)param_2[3] < uVar4) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar5 + 0x3e1U) {
      uVar4 = lVar5 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar3 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_14005014d:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar5 = param_2[2];
    uVar4 = lVar5 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar4;
  *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x29;
  return;
}

