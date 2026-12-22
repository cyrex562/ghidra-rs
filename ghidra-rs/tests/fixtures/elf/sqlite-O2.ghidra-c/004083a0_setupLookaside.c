
undefined8 setupLookaside(long param_1,long *param_2,uint param_3,int param_4)

{
  int iVar1;
  uint uVar2;
  long lVar3;
  long *plVar4;
  long lVar5;
  long *plVar6;
  uint uVar7;
  long *plVar8;
  ulong uVar9;
  long *plVar10;
  bool bVar11;
  undefined1 auVar12 [16];
  
  iVar1 = sqlite3LookasideUsed(param_1,0);
  if (0 < iVar1) {
    return 5;
  }
  if (*(char *)(param_1 + 0x1a0) == '\0') {
    if ((int)(param_3 & 0xfffffff8) < 9) goto LAB_004083dd;
LAB_00408448:
    lVar5 = (long)(int)param_3 * (long)param_4;
    if (param_4 < 1) goto LAB_004083dd;
    plVar4 = param_2;
    if (param_2 == (long *)0x0) {
      if (sqlite3Hooks != (code *)0x0) {
        (*sqlite3Hooks)();
      }
      plVar4 = (long *)sqlite3Malloc(lVar5);
      if (DAT_004db888 != (code *)0x0) {
        (*DAT_004db888)();
      }
      if (plVar4 != (long *)0x0) {
        iVar1 = (*DAT_004d9198)(plVar4);
        lVar5 = (long)iVar1;
      }
    }
    param_3 = param_3 & 0xfffffff8;
    iVar1 = param_3 + 0x180;
    if ((int)param_3 < 0x180) {
      if (0xff < (int)param_3) {
        iVar1 = param_3 + 0x80;
        goto LAB_00408475;
      }
      uVar2 = (uint)(lVar5 / (long)(int)param_3);
      iVar1 = 0;
    }
    else {
LAB_00408475:
      uVar2 = (uint)(lVar5 / (long)iVar1);
      lVar5 = lVar5 - (int)(uVar2 * param_3);
      lVar3 = lVar5 + 0x7f;
      if (-1 < lVar5) {
        lVar3 = lVar5;
      }
      iVar1 = (int)(lVar3 >> 7);
    }
    *(long **)(param_1 + 0x1e0) = plVar4;
    *(undefined1 (*) [16])(param_1 + 0x1b8) = (undefined1  [16])0x0;
    auVar12 = pshuflw((undefined1  [16])0x0,ZEXT416(param_3),0);
    *(int *)(param_1 + 0x19c) = auVar12._0_4_;
    if (plVar4 != (long *)0x0) {
      if (0 < (int)uVar2) {
        lVar5 = (long)(int)param_3;
        uVar7 = 0;
        plVar10 = plVar4;
        plVar8 = (long *)0;
        while( true ) {
          plVar6 = plVar10;
          uVar9 = (ulong)uVar7;
          uVar7 = uVar7 + 1;
          *plVar6 = (long)plVar8;
          if (uVar2 == uVar7) break;
          plVar10 = (long *)((long)plVar6 + lVar5);
          plVar8 = plVar6;
        }
        plVar10 = (long *)((long)plVar4 + uVar9 * lVar5);
        plVar4 = (long *)((long)plVar4 + uVar9 * lVar5 + lVar5);
        *(long **)(param_1 + 0x1b8) = plVar10;
      }
      *(long **)(param_1 + 0x1d8) = plVar4;
      *(undefined1 (*) [16])(param_1 + 0x1c8) = (undefined1  [16])0x0;
      plVar10 = plVar4;
      if (0 < iVar1) {
        plVar8 = (long *)0x0;
        while( true ) {
          plVar6 = plVar10;
          *plVar6 = (long)plVar8;
          if (plVar6 + 0x10 == plVar4 + (long)iVar1 * 0x10) break;
          plVar10 = plVar6 + 0x10;
          plVar8 = plVar6;
        }
        plVar10 = plVar4 + (ulong)(iVar1 - 1) * 0x10 + 0x10;
        *(long **)(param_1 + 0x1c8) = plVar4 + (ulong)(iVar1 - 1) * 0x10;
      }
      bVar11 = param_2 == (long *)0x0;
      *(long **)(param_1 + 0x1e8) = plVar10;
      *(undefined4 *)(param_1 + 0x198) = 0;
      iVar1 = uVar2 + iVar1;
      goto LAB_0040842b;
    }
  }
  else {
    sqlite3_free(*(undefined8 *)(param_1 + 0x1e0));
    if (8 < (int)(param_3 & 0xfffffff8)) goto LAB_00408448;
LAB_004083dd:
    *(undefined2 *)(param_1 + 0x19e) = 0;
    *(undefined1 (*) [16])(param_1 + 0x1b8) = (undefined1  [16])0x0;
  }
  *(long *)(param_1 + 0x1e8) = param_1;
  bVar11 = false;
  *(undefined1 (*) [16])(param_1 + 0x1c8) = (undefined1  [16])0x0;
  iVar1 = 0;
  *(undefined4 *)(param_1 + 0x198) = 1;
  *(undefined2 *)(param_1 + 0x19c) = 0;
  *(long *)(param_1 + 0x1d8) = param_1;
  *(long *)(param_1 + 0x1e0) = param_1;
LAB_0040842b:
  *(bool *)(param_1 + 0x1a0) = bVar11;
  *(int *)(param_1 + 0x1a4) = iVar1;
  return 0;
}

