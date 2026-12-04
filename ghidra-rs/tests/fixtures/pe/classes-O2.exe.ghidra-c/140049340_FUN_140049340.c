
void FUN_140049340(longlong param_1,longlong param_2)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong _NewSize;
  
  lVar3 = *(longlong *)(param_2 + 0x10);
  if (lVar3 + 5U <= *(ulonglong *)(param_2 + 0x18)) {
    lVar1 = *(longlong *)(param_2 + 8);
    *(undefined1 *)(lVar1 + 4 + lVar3) = 0x3a;
    *(undefined4 *)(lVar1 + lVar3) = 0x3a647473;
    lVar3 = *(longlong *)(param_2 + 0x10) + 5;
    *(longlong *)(param_2 + 0x10) = lVar3;
                    /* WARNING: Could not recover jumptable at 0x00014004941d. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*(code *)(&DAT_140065b00 + *(int *)(&DAT_140065b00 + (ulonglong)*(uint *)(param_1 + 0xc) * 4)))
              (lVar3,7);
    return;
  }
  _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
  if (_NewSize <= lVar3 + 0x3e5U) {
    _NewSize = lVar3 + 0x3e5U;
  }
  *(ulonglong *)(param_2 + 0x18) = _NewSize;
  pvVar2 = realloc(*(void **)(param_2 + 8),_NewSize);
  *(void **)(param_2 + 8) = pvVar2;
  if (pvVar2 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  lVar3 = *(longlong *)(param_2 + 0x10);
  *(undefined1 *)((longlong)pvVar2 + lVar3 + 4) = 0x3a;
  *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x3a647473;
  lVar3 = *(longlong *)(param_2 + 0x10) + 5;
  *(longlong *)(param_2 + 0x10) = lVar3;
                    /* WARNING: Could not recover jumptable at 0x0001400493d4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*(code *)(&DAT_140065b00 + *(int *)(&DAT_140065b00 + (ulonglong)*(uint *)(param_1 + 0xc) * 4)))
            (lVar3,7);
  return;
}

