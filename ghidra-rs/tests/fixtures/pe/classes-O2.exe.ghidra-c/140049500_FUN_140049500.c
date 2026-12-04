
void FUN_140049500(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  void *pvVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  undefined8 *local_38;
  ulonglong local_30;
  
  lVar4 = *(longlong *)(param_2 + 0x10);
  if (*(ulonglong *)(param_2 + 0x18) < lVar4 + 5U) {
    uVar5 = *(ulonglong *)(param_2 + 0x18) * 2;
    if (uVar5 <= lVar4 + 0x3e5U) {
      uVar5 = lVar4 + 0x3e5U;
    }
    *(ulonglong *)(param_2 + 0x18) = uVar5;
    pvVar2 = realloc(*(void **)(param_2 + 8),uVar5);
    *(void **)(param_2 + 8) = pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_14004970f;
    lVar4 = *(longlong *)(param_2 + 0x10);
  }
  else {
    pvVar2 = *(void **)(param_2 + 8);
  }
  *(undefined1 *)((longlong)pvVar2 + lVar4 + 4) = 0x3a;
  *(undefined4 *)((longlong)pvVar2 + lVar4) = 0x3a647473;
  *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + 5;
  (**(code **)(*param_1 + 0x28))(&local_38,param_1);
  if (local_30 != 0) {
    lVar4 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar4 + local_30) {
      uVar3 = lVar4 + local_30 + 0x3e0;
      uVar5 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar5 <= uVar3) {
        uVar5 = uVar3;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar5;
      pvVar2 = realloc(*(void **)(param_2 + 8),uVar5);
      *(void **)(param_2 + 8) = pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004970f;
      lVar4 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar2 = *(void **)(param_2 + 8);
    }
    FUN_140010230((undefined8 *)(lVar4 + (longlong)pvVar2),local_38,local_30);
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + local_30;
  }
  if (1 < *(uint *)((longlong)param_1 + 0xc)) {
    lVar4 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar4 + 0x1dU) {
      uVar5 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar5 <= lVar4 + 0x3fdU) {
        uVar5 = lVar4 + 0x3fdU;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar5;
      pvVar2 = realloc(*(void **)(param_2 + 8),uVar5);
      *(void **)(param_2 + 8) = pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004970f;
      lVar4 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar2 = *(void **)(param_2 + 8);
    }
    builtin_strncpy((char *)((longlong)pvVar2 + lVar4 + 0xd),"har_traits<char>",0x10);
    builtin_strncpy((char *)((longlong)pvVar2 + lVar4),"<char, std::char",0x10);
    lVar1 = *(longlong *)(param_2 + 0x10);
    lVar4 = lVar1 + 0x1d;
    *(longlong *)(param_2 + 0x10) = lVar4;
    if (*(int *)((longlong)param_1 + 0xc) == 2) {
      if (*(ulonglong *)(param_2 + 0x18) < lVar1 + 0x33U) {
        uVar5 = *(ulonglong *)(param_2 + 0x18) * 2;
        if (uVar5 <= lVar1 + 0x413U) {
          uVar5 = lVar1 + 0x413U;
        }
        *(ulonglong *)(param_2 + 0x18) = uVar5;
        pvVar2 = realloc(*(void **)(param_2 + 8),uVar5);
        *(void **)(param_2 + 8) = pvVar2;
        if (pvVar2 == (void *)0x0) goto LAB_14004970f;
        lVar4 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar2 = *(void **)(param_2 + 8);
      }
      builtin_strncpy((char *)((longlong)pvVar2 + lVar4),", std::allocator",0x10);
      *(undefined8 *)((longlong)pvVar2 + lVar4 + 0xe) = 0x3e726168633c726f;
      lVar4 = *(longlong *)(param_2 + 0x10) + 0x16;
      *(longlong *)(param_2 + 0x10) = lVar4;
    }
    if (*(ulonglong *)(param_2 + 0x18) < lVar4 + 1U) {
      uVar5 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar5 <= lVar4 + 0x3e1U) {
        uVar5 = lVar4 + 0x3e1U;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar5;
      pvVar2 = realloc(*(void **)(param_2 + 8),uVar5);
      *(void **)(param_2 + 8) = pvVar2;
      if (pvVar2 == (void *)0x0) {
LAB_14004970f:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar4 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar2 = *(void **)(param_2 + 8);
    }
    *(undefined1 *)((longlong)pvVar2 + lVar4) = 0x3e;
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + 1;
  }
  return;
}

