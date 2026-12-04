
void FUN_14003e8c0(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  void *pvVar4;
  longlong lVar5;
  ulonglong _NewSize;
  
  uVar1 = *(ulonglong *)(param_1 + 0x18);
  if (uVar1 != 0) {
    puVar2 = *(undefined8 **)(param_1 + 0x10);
    lVar5 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar5 + uVar1) {
      uVar3 = lVar5 + uVar1 + 0x3e0;
      _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
      if (_NewSize <= uVar3) {
        _NewSize = uVar3;
      }
      *(ulonglong *)(param_2 + 0x18) = _NewSize;
      pvVar4 = realloc(*(void **)(param_2 + 8),_NewSize);
      *(void **)(param_2 + 8) = pvVar4;
      if (pvVar4 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar5 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar4 = *(void **)(param_2 + 8);
    }
    FUN_140012c40((undefined8 *)(lVar5 + (longlong)pvVar4),puVar2,uVar1);
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar1;
  }
  return;
}

