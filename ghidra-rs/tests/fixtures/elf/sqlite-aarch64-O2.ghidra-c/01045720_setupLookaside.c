
undefined8 setupLookaside(long param_1,undefined8 *param_2,uint param_3,int param_4)

{
  uint uVar1;
  ulong uVar2;
  ulong uVar3;
  int iVar4;
  undefined8 *puVar5;
  int iVar6;
  long *plVar7;
  int iVar8;
  int iVar9;
  undefined8 *puVar10;
  long lVar11;
  undefined8 *puVar12;
  
  plVar7 = *(long **)(param_1 + 0x1b8);
  if (plVar7 == (long *)0x0) {
    iVar4 = 2;
    plVar7 = *(long **)(param_1 + 0x1c0);
    if (plVar7 == (long *)0x0) goto LAB_010457a8;
LAB_01045758:
    iVar6 = -1;
    do {
      plVar7 = (long *)*plVar7;
      iVar6 = iVar6 + 1;
    } while (plVar7 != (long *)0x0);
    plVar7 = *(long **)(param_1 + 0x1c8);
    if (plVar7 != (long *)0x0) goto LAB_01045770;
LAB_010457b4:
    iVar8 = -1;
    plVar7 = *(long **)(param_1 + 0x1d0);
    if (plVar7 == (long *)0x0) goto LAB_010457c0;
LAB_01045788:
    iVar9 = -1;
    do {
      plVar7 = (long *)*plVar7;
      iVar9 = iVar9 + 1;
    } while (plVar7 != (long *)0x0);
  }
  else {
    iVar4 = 2;
    do {
      plVar7 = (long *)*plVar7;
      iVar4 = iVar4 + 1;
    } while (plVar7 != (long *)0x0);
    plVar7 = *(long **)(param_1 + 0x1c0);
    if (plVar7 != (long *)0x0) goto LAB_01045758;
LAB_010457a8:
    iVar6 = -1;
    plVar7 = *(long **)(param_1 + 0x1c8);
    if (plVar7 == (long *)0x0) goto LAB_010457b4;
LAB_01045770:
    iVar8 = -1;
    do {
      plVar7 = (long *)*plVar7;
      iVar8 = iVar8 + 1;
    } while (plVar7 != (long *)0x0);
    plVar7 = *(long **)(param_1 + 0x1d0);
    if (plVar7 != (long *)0x0) goto LAB_01045788;
LAB_010457c0:
    iVar9 = -1;
  }
  if ((iVar4 + iVar8 + iVar6 + iVar9) - *(int *)(param_1 + 0x1a4) < -1) {
    return 5;
  }
  if ((*(char *)(param_1 + 0x1a0) != '\0') && (lVar11 = *(long *)(param_1 + 0x1e0), lVar11 != 0)) {
    if (sqlite3Config != 0) {
      iVar4 = (*DAT_01118580)(lVar11);
      sqlite3Stat = sqlite3Stat - iVar4;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar11);
  }
  uVar1 = param_3 & 0xfffffff8;
  if (((int)uVar1 < 9) || (param_4 < 1)) {
    *(undefined2 *)(param_1 + 0x19e) = 0;
    *(undefined8 *)(param_1 + 0x1b8) = 0;
    *(undefined8 *)(param_1 + 0x1c0) = 0;
  }
  else {
    lVar11 = (long)param_4 * (long)(int)param_3;
    if (param_2 == (undefined8 *)0x0) {
      if (sqlite3Hooks_0 != (code *)0x0) {
        (*sqlite3Hooks_0)();
      }
      puVar5 = (undefined8 *)sqlite3Malloc(lVar11);
      if (sqlite3Hooks_1 != (code *)0x0) {
        (*sqlite3Hooks_1)();
      }
      if (puVar5 != (undefined8 *)0x0) {
        iVar4 = (*DAT_01118580)(puVar5);
        lVar11 = (long)iVar4;
      }
      if (param_3 < 0x180) goto LAB_01045924;
LAB_01045890:
      iVar4 = 0;
      if ((ulong)(uVar1 + 0x180) != 0) {
        iVar4 = (int)(lVar11 / (long)(ulong)(uVar1 + 0x180));
      }
      uVar3 = lVar11 - (int)(uVar1 * iVar4);
      uVar2 = uVar3 + 0x7f;
      if (-1 < (long)uVar3) {
        uVar2 = uVar3;
      }
      iVar6 = (int)(uVar2 >> 7);
    }
    else {
      puVar5 = param_2;
      if (0x17f < param_3) goto LAB_01045890;
LAB_01045924:
      if (param_3 < 0x100) {
        iVar6 = 0;
        iVar4 = 0;
        if ((ulong)uVar1 != 0) {
          iVar4 = (int)(lVar11 / (long)(ulong)uVar1);
        }
      }
      else {
        iVar4 = 0;
        if ((ulong)(uVar1 + 0x80) != 0) {
          iVar4 = (int)(lVar11 / (long)(ulong)(uVar1 + 0x80));
        }
        uVar3 = lVar11 - (int)(uVar1 * iVar4);
        uVar2 = uVar3 + 0x7f;
        if (-1 < (long)uVar3) {
          uVar2 = uVar3;
        }
        iVar6 = (int)(uVar2 >> 7);
      }
    }
    *(undefined8 **)(param_1 + 0x1e0) = puVar5;
    *(undefined8 *)(param_1 + 0x1b8) = 0;
    *(undefined8 *)(param_1 + 0x1c0) = 0;
    *(short *)(param_1 + 0x19c) = (short)uVar1;
    *(short *)(param_1 + 0x19e) = (short)uVar1;
    if (puVar5 != (undefined8 *)0x0) {
      if (0 < iVar4) {
        puVar10 = (undefined8 *)0x0;
        puVar12 = puVar5;
        iVar8 = iVar4;
        do {
          iVar8 = iVar8 + -1;
          *puVar12 = puVar10;
          puVar5 = (undefined8 *)((long)puVar12 + (ulong)uVar1);
          puVar10 = puVar12;
          puVar12 = puVar5;
        } while (iVar8 != 0);
        *(ulong *)(param_1 + 0x1b8) = (long)puVar5 - (ulong)uVar1;
      }
      *(undefined8 *)(param_1 + 0x1c8) = 0;
      *(undefined8 *)(param_1 + 0x1d0) = 0;
      *(undefined8 **)(param_1 + 0x1d8) = puVar5;
      if (0 < iVar6) {
        puVar10 = (undefined8 *)0x0;
        iVar8 = iVar6;
        do {
          puVar12 = puVar5;
          iVar8 = iVar8 + -1;
          puVar5 = puVar12 + 0x10;
          *puVar12 = puVar10;
          puVar10 = puVar12;
        } while (iVar8 != 0);
        *(undefined8 **)(param_1 + 0x1c8) = puVar12;
      }
      iVar6 = iVar6 + iVar4;
      *(undefined8 **)(param_1 + 0x1e8) = puVar5;
      *(undefined4 *)(param_1 + 0x198) = 0;
      *(bool *)(param_1 + 0x1a0) = param_2 == (undefined8 *)0x0;
      goto LAB_01045a08;
    }
  }
  iVar6 = 0;
  *(undefined8 *)(param_1 + 0x1c8) = 0;
  *(undefined8 *)(param_1 + 0x1d0) = 0;
  *(long *)(param_1 + 0x1d8) = param_1;
  *(long *)(param_1 + 0x1e0) = param_1;
  *(long *)(param_1 + 0x1e8) = param_1;
  *(undefined4 *)(param_1 + 0x198) = 1;
  *(undefined2 *)(param_1 + 0x19c) = 0;
  *(undefined1 *)(param_1 + 0x1a0) = 0;
LAB_01045a08:
  *(int *)(param_1 + 0x1a4) = iVar6;
  return 0;
}

