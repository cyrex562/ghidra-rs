
undefined8 vdbeIncrMergerNew(long param_1,int *param_2,long *param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  long *plVar4;
  long lVar5;
  long lVar6;
  
  if (DAT_004d92f0 != (code *)0x0) {
    iVar2 = (*DAT_004d92f0)(100);
    if (iVar2 != 0) goto LAB_00418230;
  }
  plVar4 = (long *)sqlite3Malloc(0x48);
  if (plVar4 != (long *)0x0) {
    plVar4[8] = 0;
    *(undefined1 (*) [16])(plVar4 + 2) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar4 + 4) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(plVar4 + 6) = (undefined1  [16])0x0;
    lVar5 = *(long *)(param_1 + 0x10);
    *param_3 = (long)plVar4;
    iVar2 = *(int *)(lVar5 + 4);
    plVar4[1] = (long)param_2;
    *plVar4 = param_1;
    iVar1 = *(int *)(lVar5 + 8);
    iVar2 = iVar2 / 2;
    iVar3 = iVar1 + 9;
    if (iVar1 + 8 < iVar2) {
      iVar3 = iVar2;
    }
    *(int *)(plVar4 + 3) = iVar3;
    *(long *)(param_1 + 0x60) = *(long *)(param_1 + 0x60) + (long)iVar3;
    return 0;
  }
LAB_00418230:
  *param_3 = 0;
  if ((param_2 != (int *)0x0) && (0 < *param_2)) {
    lVar5 = 0;
    do {
      lVar6 = lVar5 + 1;
      vdbePmaReaderClear(lVar5 * 0x50 + *(long *)(param_2 + 6));
      lVar5 = lVar6;
    } while ((int)lVar6 < *param_2);
  }
  sqlite3_free(param_2);
  return 7;
}

