
void FUN_140045ad0(undefined8 param_1,longlong param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong _NewSize;
  
  lVar2 = *(longlong *)(param_2 + 0x10);
  if (*(ulonglong *)(param_2 + 0x18) < lVar2 + 9U) {
    _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
    if (_NewSize <= lVar2 + 0x3e9U) {
      _NewSize = lVar2 + 0x3e9U;
    }
    *(ulonglong *)(param_2 + 0x18) = _NewSize;
    pvVar1 = realloc(*(void **)(param_2 + 8),_NewSize);
    *(void **)(param_2 + 8) = pvVar1;
    if (pvVar1 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = *(longlong *)(param_2 + 0x10);
  }
  else {
    pvVar1 = *(void **)(param_2 + 8);
  }
  *(undefined8 *)((longlong)pvVar1 + lVar2) = 0x656d616e65707974;
  *(undefined1 *)((longlong)pvVar1 + lVar2 + 8) = 0x20;
  *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + 9;
  return;
}

