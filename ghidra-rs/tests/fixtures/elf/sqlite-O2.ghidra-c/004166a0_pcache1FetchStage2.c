
long * pcache1FetchStage2(long *param_1,uint param_2,int param_3)

{
  long lVar1;
  long *plVar2;
  ulong uVar3;
  int iVar4;
  int iVar5;
  long *plVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  uint uVar10;
  int iVar11;
  long *plVar12;
  long lVar13;
  
  lVar7 = *param_1;
  if (param_3 == 1) {
    uVar10 = *(uint *)(param_1 + 7) - *(int *)((long)param_1 + 0x34);
    if (*(uint *)(lVar7 + 0x10) <= uVar10) {
      return (long *)0x0;
    }
    if (*(uint *)(param_1 + 5) <= uVar10) {
      return (long *)0x0;
    }
    if ((DAT_004db5c0 == 0) || (DAT_004db5bc < *(int *)((long)param_1 + 0x14) + (int)param_1[2])) {
      iVar4 = mem0._24_4_;
    }
    else {
      iVar4 = DAT_004db5ec;
    }
    if ((iVar4 != 0) && (*(uint *)((long)param_1 + 0x34) < uVar10)) {
      return (long *)0x0;
    }
  }
  if (*(uint *)((long)param_1 + 0x3c) <= *(uint *)(param_1 + 7)) {
    pcache1ResizeHash(param_1);
  }
  if ((*(int *)((long)param_1 + 0x1c) != 0) &&
     (plVar12 = *(long **)(lVar7 + 0x48), *(short *)((long)plVar12 + 0x16) == 0)) {
    if ((int)param_1[7] + 1U < *(uint *)((long)param_1 + 0x24)) {
      if ((DAT_004db5c0 == 0) || (DAT_004db5bc < *(int *)((long)param_1 + 0x14) + (int)param_1[2]))
      {
        iVar4 = mem0._24_4_;
      }
      else {
        iVar4 = DAT_004db5ec;
      }
      if (iVar4 == 0) goto LAB_004166dd;
    }
    lVar8 = plVar12[4];
    plVar6 = (long *)(*(long *)(lVar8 + 0x40) +
                     ((ulong)*(uint *)(plVar12 + 2) % (ulong)*(uint *)(lVar8 + 0x3c)) * 8);
    plVar2 = (long *)*plVar6;
    if ((long *)*plVar6 != plVar12) {
      do {
        plVar6 = plVar2;
        plVar2 = (long *)plVar6[3];
      } while (plVar2 != plVar12);
      plVar6 = plVar6 + 3;
    }
    *plVar6 = plVar12[3];
    lVar13 = plVar12[5];
    lVar9 = plVar12[6];
    *(int *)(lVar8 + 0x38) = *(int *)(lVar8 + 0x38) + -1;
    *(long *)(lVar9 + 0x28) = lVar13;
    *(long *)(lVar13 + 0x30) = lVar9;
    lVar13 = param_1[3];
    plVar12[5] = 0;
    *(int *)(lVar8 + 0x34) = *(int *)(lVar8 + 0x34) + -1;
    if (*(int *)(lVar8 + 0x18) == (int)lVar13) {
      plVar6 = (long *)plVar12[1];
      *(int *)(lVar7 + 0x14) =
           *(int *)(lVar7 + 0x14) - (*(int *)(lVar8 + 0x1c) - *(int *)((long)param_1 + 0x1c));
      goto LAB_00416705;
    }
    if (*(short *)((long)plVar12 + 0x14) == 0) {
      pcache1Free(*plVar12);
    }
    else {
      plVar12[3] = *(long *)(lVar8 + 0x48);
      *(long **)(lVar8 + 0x48) = plVar12;
    }
    **(int **)(lVar8 + 8) = **(int **)(lVar8 + 8) + -1;
  }
LAB_004166dd:
  plVar12 = (long *)param_1[9];
  if (plVar12 == (long *)0x0) {
    if ((((int)param_1[7] == 0) && (DAT_004db5b8 != 0)) &&
       (uVar10 = *(uint *)((long)param_1 + 0x24), 2 < uVar10)) {
      if (sqlite3Hooks != (code *)0x0) {
        (*sqlite3Hooks)();
        uVar10 = *(uint *)((long)param_1 + 0x24);
      }
      if (DAT_004db5b8 < 1) {
        lVar7 = (long)DAT_004db5b8 * -0x400;
      }
      else {
        lVar7 = (long)DAT_004db5b8 * (long)(int)param_1[3];
      }
      lVar8 = (ulong)uVar10 * (long)(int)param_1[3];
      if (lVar8 <= lVar7) {
        lVar7 = lVar8;
      }
      lVar7 = sqlite3Malloc(lVar7);
      param_1[10] = lVar7;
      if (DAT_004db888 != (code *)0x0) {
        (*DAT_004db888)();
      }
      if (lVar7 == 0) {
        plVar12 = (long *)param_1[9];
      }
      else {
        iVar5 = (*DAT_004d9198)(lVar7);
        iVar4 = (int)param_1[3];
        lVar9 = (long)(int)param_1[2];
        lVar8 = lVar7 + 0x38 + lVar9;
        lVar13 = param_1[9];
        iVar11 = iVar5 / iVar4;
        do {
          *(long *)(lVar8 + -0x30) = lVar8;
          lVar1 = lVar8 + -0x38;
          *(long *)(lVar8 + -0x38) = (-0x38 - lVar9) + lVar8;
          *(long *)(lVar8 + -0x20) = lVar13;
          *(undefined8 *)(lVar8 + -8) = 0;
          *(undefined4 *)(lVar8 + -0x24) = 1;
          lVar8 = lVar8 + iVar4;
          iVar11 = iVar11 + -1;
          lVar13 = lVar1;
        } while (iVar11 != 0);
        plVar12 = (long *)((ulong)(iVar5 / iVar4 - 1) * (long)iVar4 + lVar9 + lVar7);
        param_1[9] = (long)plVar12;
      }
      if (plVar12 != (long *)0x0) goto LAB_004166ea;
    }
    if (param_3 == 1) {
      if (sqlite3Hooks == (code *)0x0) {
        lVar7 = pcache1Alloc((int)param_1[3]);
      }
      else {
        (*sqlite3Hooks)();
        lVar7 = pcache1Alloc((int)param_1[3]);
      }
      if (DAT_004db888 != (code *)0x0) {
        (*DAT_004db888)();
      }
    }
    else {
      lVar7 = pcache1Alloc((int)param_1[3]);
    }
    if (lVar7 == 0) {
      return (long *)0x0;
    }
    plVar12 = (long *)((int)param_1[2] + lVar7);
    plVar6 = plVar12 + 7;
    *plVar12 = lVar7;
    plVar12[1] = (long)plVar6;
    *(undefined4 *)((long)plVar12 + 0x14) = 0;
    plVar12[6] = 0;
  }
  else {
LAB_004166ea:
    plVar6 = (long *)plVar12[1];
    param_1[9] = plVar12[3];
    plVar12[3] = 0;
  }
  *(int *)param_1[1] = *(int *)param_1[1] + 1;
LAB_00416705:
  *(int *)(param_1 + 7) = (int)param_1[7] + 1;
  uVar3 = (ulong)param_2 % (ulong)*(uint *)((long)param_1 + 0x3c);
  lVar7 = param_1[8];
  *(uint *)(plVar12 + 2) = param_2;
  lVar7 = *(long *)(lVar7 + uVar3 * 8);
  plVar12[4] = (long)param_1;
  plVar12[5] = 0;
  plVar12[3] = lVar7;
  *plVar6 = 0;
  *(long **)(param_1[8] + uVar3 * 8) = plVar12;
  if (*(uint *)((long)param_1 + 0x2c) < param_2) {
    *(uint *)((long)param_1 + 0x2c) = param_2;
  }
  return plVar12;
}

