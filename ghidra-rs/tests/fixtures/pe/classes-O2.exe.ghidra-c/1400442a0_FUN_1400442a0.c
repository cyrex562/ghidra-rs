
void FUN_1400442a0(longlong param_1,longlong param_2)

{
  byte bVar1;
  ulonglong uVar2;
  void *pvVar3;
  longlong lVar4;
  ulonglong _NewSize;
  char *pcVar5;
  ulonglong uVar6;
  
  bVar1 = *(byte *)(param_1 + 0xb);
  uVar6 = (ulonglong)bVar1 ^ 5;
  lVar4 = *(longlong *)(param_2 + 0x10);
  if (*(ulonglong *)(param_2 + 0x18) < uVar6 + lVar4) {
    uVar2 = uVar6 + lVar4 + 0x3e0;
    _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
    if (_NewSize <= uVar2) {
      _NewSize = uVar2;
    }
    *(ulonglong *)(param_2 + 0x18) = _NewSize;
    pvVar3 = realloc(*(void **)(param_2 + 8),_NewSize);
    *(void **)(param_2 + 8) = pvVar3;
    if (pvVar3 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar4 = *(longlong *)(param_2 + 0x10);
  }
  else {
    pvVar3 = *(void **)(param_2 + 8);
  }
  pcVar5 = "false";
  if (bVar1 != 0) {
    pcVar5 = "true";
  }
  FUN_140010230((undefined8 *)(lVar4 + (longlong)pvVar3),(undefined8 *)pcVar5,uVar6);
  *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar6;
  return;
}

