
void FUN_14004c560(longlong param_1,longlong param_2)

{
  void *pvVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  undefined8 *local_28;
  ulonglong local_20;
  
  if (*(char *)(param_1 + 0x18) == '\x01') {
    lVar3 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar3 + 1U) {
      uVar4 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar4 <= lVar3 + 0x3e1U) {
        uVar4 = lVar3 + 0x3e1U;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar4;
      pvVar1 = realloc(*(void **)(param_2 + 8),uVar4);
      *(void **)(param_2 + 8) = pvVar1;
      if (pvVar1 == (void *)0x0) goto LAB_14004c63e;
      lVar3 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar1 = *(void **)(param_2 + 8);
    }
    *(undefined1 *)((longlong)pvVar1 + lVar3) = 0x7e;
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + 1;
  }
  (**(code **)(**(longlong **)(param_1 + 0x10) + 0x28))(&local_28);
  if (local_20 != 0) {
    lVar3 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar3 + local_20) {
      uVar2 = lVar3 + local_20 + 0x3e0;
      uVar4 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar4 <= uVar2) {
        uVar4 = uVar2;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar4;
      pvVar1 = realloc(*(void **)(param_2 + 8),uVar4);
      *(void **)(param_2 + 8) = pvVar1;
      if (pvVar1 == (void *)0x0) {
LAB_14004c63e:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar3 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar1 = *(void **)(param_2 + 8);
    }
    FUN_140012c40((undefined8 *)(lVar3 + (longlong)pvVar1),local_28,local_20);
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + local_20;
  }
  return;
}

