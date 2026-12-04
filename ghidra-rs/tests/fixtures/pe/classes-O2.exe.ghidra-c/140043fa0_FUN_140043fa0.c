
void FUN_140043fa0(longlong param_1,longlong param_2)

{
  undefined8 *puVar1;
  char *pcVar2;
  void *pvVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  if (3 < *(ulonglong *)(param_1 + 0x18)) {
    if (*(char *)(param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 0x28) = *(int *)(param_2 + 0x28) + 1;
    }
    lVar5 = *(longlong *)(param_2 + 0x10);
    uVar8 = lVar5 + 1;
    if (*(ulonglong *)(param_2 + 0x18) < uVar8) {
      uVar8 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar8 <= lVar5 + 0x3e1U) {
        uVar8 = lVar5 + 0x3e1U;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar8;
      pvVar3 = realloc(*(void **)(param_2 + 8),uVar8);
      *(void **)(param_2 + 8) = pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004427f;
      lVar5 = *(longlong *)(param_2 + 0x10);
      uVar8 = lVar5 + 1;
    }
    else {
      pvVar3 = *(void **)(param_2 + 8);
    }
    *(ulonglong *)(param_2 + 0x10) = uVar8;
    *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x28;
    uVar8 = *(ulonglong *)(param_1 + 0x18);
    if (uVar8 != 0) {
      puVar1 = *(undefined8 **)(param_1 + 0x10);
      lVar5 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar5 + uVar8) {
        uVar4 = lVar5 + uVar8 + 0x3e0;
        uVar7 = *(ulonglong *)(param_2 + 0x18) * 2;
        if (uVar7 <= uVar4) {
          uVar7 = uVar4;
        }
        *(ulonglong *)(param_2 + 0x18) = uVar7;
        pvVar3 = realloc(*(void **)(param_2 + 8),uVar7);
        *(void **)(param_2 + 8) = pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_14004427f;
        lVar5 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar3 = *(void **)(param_2 + 8);
      }
      FUN_140010230((undefined8 *)(lVar5 + (longlong)pvVar3),puVar1,uVar8);
      *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar8;
    }
    if (*(char *)(param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 0x28) = *(int *)(param_2 + 0x28) + -1;
    }
    lVar5 = *(longlong *)(param_2 + 0x10);
    uVar8 = lVar5 + 1;
    if (*(ulonglong *)(param_2 + 0x18) < uVar8) {
      uVar8 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar8 <= lVar5 + 0x3e1U) {
        uVar8 = lVar5 + 0x3e1U;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar8;
      pvVar3 = realloc(*(void **)(param_2 + 8),uVar8);
      *(void **)(param_2 + 8) = pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004427f;
      lVar5 = *(longlong *)(param_2 + 0x10);
      uVar8 = lVar5 + 1;
    }
    else {
      pvVar3 = *(void **)(param_2 + 8);
    }
    *(ulonglong *)(param_2 + 0x10) = uVar8;
    *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x29;
  }
  pcVar2 = *(char **)(param_1 + 0x20);
  if (*pcVar2 == 'n') {
    lVar5 = *(longlong *)(param_2 + 0x10);
    uVar8 = lVar5 + 1;
    if (*(ulonglong *)(param_2 + 0x18) < uVar8) {
      uVar8 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar8 <= lVar5 + 0x3e1U) {
        uVar8 = lVar5 + 0x3e1U;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar8;
      pvVar3 = realloc(*(void **)(param_2 + 8),uVar8);
      *(void **)(param_2 + 8) = pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004427f;
      lVar5 = *(longlong *)(param_2 + 0x10);
      uVar8 = lVar5 + 1;
    }
    else {
      pvVar3 = *(void **)(param_2 + 8);
    }
    *(ulonglong *)(param_2 + 0x10) = uVar8;
    *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x2d;
    uVar8 = *(longlong *)(param_1 + 0x28) - 1;
    if (uVar8 != 0) {
      lVar5 = *(longlong *)(param_1 + 0x20);
      lVar6 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar6 + uVar8) {
        uVar4 = lVar6 + uVar8 + 0x3e0;
        uVar7 = *(ulonglong *)(param_2 + 0x18) * 2;
        if (uVar7 <= uVar4) {
          uVar7 = uVar4;
        }
        *(ulonglong *)(param_2 + 0x18) = uVar7;
        pvVar3 = realloc(*(void **)(param_2 + 8),uVar7);
        *(void **)(param_2 + 8) = pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_14004427f;
        lVar6 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar3 = *(void **)(param_2 + 8);
      }
      FUN_140010230((undefined8 *)(lVar6 + (longlong)pvVar3),(undefined8 *)(lVar5 + 1),uVar8);
      *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar8;
    }
  }
  else {
    uVar8 = *(ulonglong *)(param_1 + 0x28);
    if (uVar8 != 0) {
      lVar5 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar5 + uVar8) {
        uVar4 = lVar5 + uVar8 + 0x3e0;
        uVar7 = *(ulonglong *)(param_2 + 0x18) * 2;
        if (uVar7 <= uVar4) {
          uVar7 = uVar4;
        }
        *(ulonglong *)(param_2 + 0x18) = uVar7;
        pvVar3 = realloc(*(void **)(param_2 + 8),uVar7);
        *(void **)(param_2 + 8) = pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_14004427f;
        lVar5 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar3 = *(void **)(param_2 + 8);
      }
      FUN_140010230((undefined8 *)(lVar5 + (longlong)pvVar3),(undefined8 *)pcVar2,uVar8);
      *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar8;
    }
  }
  uVar8 = *(ulonglong *)(param_1 + 0x18);
  if ((uVar8 < 4) && (uVar8 != 0)) {
    puVar1 = *(undefined8 **)(param_1 + 0x10);
    lVar5 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar5 + uVar8) {
      uVar4 = lVar5 + uVar8 + 0x3e0;
      uVar7 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar7 <= uVar4) {
        uVar7 = uVar4;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar7;
      pvVar3 = realloc(*(void **)(param_2 + 8),uVar7);
      *(void **)(param_2 + 8) = pvVar3;
      if (pvVar3 == (void *)0x0) {
LAB_14004427f:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar5 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar3 = *(void **)(param_2 + 8);
    }
    FUN_140010230((undefined8 *)(lVar5 + (longlong)pvVar3),puVar1,uVar8);
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar8;
  }
  return;
}

