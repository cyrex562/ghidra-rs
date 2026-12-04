
void FUN_1400468c0(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  void *pvVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong _NewSize;
  
  lVar4 = *(longlong *)(param_2 + 0x10);
  if (*(ulonglong *)(param_2 + 0x18) < lVar4 + 2U) {
    uVar5 = *(ulonglong *)(param_2 + 0x18) * 2;
    if (uVar5 <= lVar4 + 0x3e2U) {
      uVar5 = lVar4 + 0x3e2U;
    }
    *(ulonglong *)(param_2 + 0x18) = uVar5;
    pvVar2 = realloc(*(void **)(param_2 + 8),uVar5);
    *(void **)(param_2 + 8) = pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_140046990;
    lVar4 = *(longlong *)(param_2 + 0x10);
  }
  else {
    pvVar2 = *(void **)(param_2 + 8);
  }
  *(undefined2 *)((longlong)pvVar2 + lVar4) = 0x7066;
  lVar4 = *(longlong *)(param_2 + 0x10) + 2;
  *(longlong *)(param_2 + 0x10) = lVar4;
  uVar5 = *(ulonglong *)(param_1 + 0x18);
  if (uVar5 != 0) {
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar4 + uVar5) {
      uVar3 = lVar4 + uVar5 + 0x3e0;
      _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
      if (_NewSize <= uVar3) {
        _NewSize = uVar3;
      }
      *(ulonglong *)(param_2 + 0x18) = _NewSize;
      pvVar2 = realloc(*(void **)(param_2 + 8),_NewSize);
      *(void **)(param_2 + 8) = pvVar2;
      if (pvVar2 == (void *)0x0) {
LAB_140046990:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar4 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar2 = *(void **)(param_2 + 8);
    }
    FUN_140010230((undefined8 *)(lVar4 + (longlong)pvVar2),puVar1,uVar5);
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar5;
  }
  return;
}

