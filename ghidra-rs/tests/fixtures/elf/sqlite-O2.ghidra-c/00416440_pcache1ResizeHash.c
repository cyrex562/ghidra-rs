
void pcache1ResizeHash(long param_1)

{
  long *plVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  void *__s;
  uint uVar5;
  long *plVar6;
  long *plVar7;
  
  uVar5 = *(int *)(param_1 + 0x3c) * 2;
  if (uVar5 < 0x100) {
    uVar5 = 0x100;
  }
  if ((*(int *)(param_1 + 0x3c) != 0) && (sqlite3Hooks != (code *)0x0)) {
    (*sqlite3Hooks)();
  }
  __s = (void *)sqlite3Malloc((ulong)uVar5 * 8);
  if (__s == (void *)0x0) {
    if (*(int *)(param_1 + 0x3c) == 0) {
      return;
    }
    if (DAT_004db888 == (code *)0x0) {
      return;
    }
                    /* WARNING: Could not recover jumptable at 0x00416557. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_004db888)();
    return;
  }
  memset(__s,0,(ulong)uVar5 * 8);
  uVar2 = *(uint *)(param_1 + 0x3c);
  if (uVar2 == 0) {
    plVar7 = *(long **)(param_1 + 0x40);
  }
  else {
    if (DAT_004db888 == (code *)0x0) {
      plVar7 = *(long **)(param_1 + 0x40);
    }
    else {
      (*DAT_004db888)();
      uVar2 = *(uint *)(param_1 + 0x3c);
      plVar7 = *(long **)(param_1 + 0x40);
      if (uVar2 == 0) goto LAB_004164ab;
    }
    plVar6 = plVar7;
    do {
      lVar4 = *plVar6;
      while (lVar4 != 0) {
        lVar3 = *(long *)(lVar4 + 0x18);
        plVar1 = (long *)((long)__s + ((ulong)*(uint *)(lVar4 + 0x10) % (ulong)uVar5) * 8);
        *(long *)(lVar4 + 0x18) = *plVar1;
        *plVar1 = lVar4;
        lVar4 = lVar3;
      }
      plVar6 = plVar6 + 1;
    } while (plVar7 + uVar2 != plVar6);
  }
LAB_004164ab:
  sqlite3_free(plVar7);
  *(void **)(param_1 + 0x40) = __s;
  *(uint *)(param_1 + 0x3c) = uVar5;
  return;
}

