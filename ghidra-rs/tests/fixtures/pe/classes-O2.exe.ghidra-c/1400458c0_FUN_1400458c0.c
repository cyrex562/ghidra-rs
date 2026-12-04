
void FUN_1400458c0(longlong param_1,longlong param_2)

{
  int iVar1;
  bool bVar2;
  void *pvVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  byte bStack_21;
  
  iVar1 = *(int *)(param_1 + 0xc);
  if (iVar1 == 2) {
    lVar8 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < lVar8 + 3U) {
      uVar4 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar4 <= lVar8 + 0x3e3U) {
        uVar4 = lVar8 + 0x3e3U;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar4;
      pvVar3 = realloc(*(void **)(param_2 + 8),uVar4);
      *(void **)(param_2 + 8) = pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_140045ab2;
      lVar8 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar3 = *(void **)(param_2 + 8);
    }
    *(undefined1 *)((longlong)pvVar3 + lVar8 + 2) = 0x54;
    *(undefined2 *)((longlong)pvVar3 + lVar8) = 0x5424;
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + 3;
  }
  else {
    if (iVar1 == 1) {
      lVar8 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar8 + 2U) {
        uVar4 = *(ulonglong *)(param_2 + 0x18) * 2;
        if (uVar4 <= lVar8 + 0x3e2U) {
          uVar4 = lVar8 + 0x3e2U;
        }
        *(ulonglong *)(param_2 + 0x18) = uVar4;
        pvVar3 = realloc(*(void **)(param_2 + 8),uVar4);
        *(void **)(param_2 + 8) = pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_140045ab2;
        lVar8 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar3 = *(void **)(param_2 + 8);
      }
      *(undefined2 *)((longlong)pvVar3 + lVar8) = 0x4e24;
    }
    else {
      if (iVar1 != 0) goto LAB_1400459fd;
      lVar8 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar8 + 2U) {
        uVar4 = *(ulonglong *)(param_2 + 0x18) * 2;
        if (uVar4 <= lVar8 + 0x3e2U) {
          uVar4 = lVar8 + 0x3e2U;
        }
        *(ulonglong *)(param_2 + 0x18) = uVar4;
        pvVar3 = realloc(*(void **)(param_2 + 8),uVar4);
        *(void **)(param_2 + 8) = pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_140045ab2;
        lVar8 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar3 = *(void **)(param_2 + 8);
      }
      *(undefined2 *)((longlong)pvVar3 + lVar8) = 0x5424;
    }
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + 2;
  }
LAB_1400459fd:
  if (*(int *)(param_1 + 0x10) != 0) {
    uVar4 = (ulonglong)(*(int *)(param_1 + 0x10) - 1);
    lVar8 = 0;
    do {
      lVar7 = lVar8;
      (&bStack_21)[lVar7] = (char)uVar4 + (char)(uVar4 / 10) * -10 | 0x30;
      lVar8 = lVar7 + -1;
      bVar2 = 9 < uVar4;
      uVar4 = uVar4 / 10;
    } while (bVar2);
    lVar6 = *(longlong *)(param_2 + 0x10);
    if (*(ulonglong *)(param_2 + 0x18) < (ulonglong)(lVar6 - lVar8)) {
      uVar5 = (lVar6 - lVar8) + 0x3e0;
      uVar4 = *(ulonglong *)(param_2 + 0x18) * 2;
      if (uVar4 <= uVar5) {
        uVar4 = uVar5;
      }
      *(ulonglong *)(param_2 + 0x18) = uVar4;
      pvVar3 = realloc(*(void **)(param_2 + 8),uVar4);
      *(void **)(param_2 + 8) = pvVar3;
      if (pvVar3 == (void *)0x0) {
LAB_140045ab2:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar6 = *(longlong *)(param_2 + 0x10);
    }
    else {
      pvVar3 = *(void **)(param_2 + 8);
    }
    FUN_140010230((undefined8 *)(lVar6 + (longlong)pvVar3),(undefined8 *)(&bStack_21 + lVar7),-lVar8
                 );
    *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) - lVar8;
  }
  return;
}

