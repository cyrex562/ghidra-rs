
long * pcache1FetchStage2(long *param_1,uint param_2,int param_3)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  long lVar7;
  int iVar8;
  long *plVar9;
  int iVar10;
  long lVar11;
  undefined8 *puVar12;
  long *plVar13;
  long *plVar14;
  long lVar15;
  undefined8 uVar16;
  
  lVar15 = *param_1;
  if (param_3 == 1) {
    uVar5 = *(uint *)(param_1 + 7) - *(uint *)((long)param_1 + 0x34);
    if (*(uint *)(lVar15 + 0x10) <= uVar5) {
      return (long *)0x0;
    }
    if (*(uint *)(param_1 + 5) <= uVar5) {
      return (long *)0x0;
    }
    iVar4 = DAT_0111a790;
    if ((pcache1_g._96_4_ != 0) &&
       (*(int *)((long)param_1 + 0x14) + (int)param_1[2] <= (int)pcache1_g._92_4_)) {
      iVar4 = pcache1_g._140_4_;
    }
    if ((iVar4 != 0) && (*(uint *)((long)param_1 + 0x34) < uVar5)) {
      return (long *)0x0;
    }
  }
  if (*(uint *)((long)param_1 + 0x3c) <= *(uint *)(param_1 + 7)) {
    pcache1ResizeHash(param_1);
  }
  iVar4 = *(int *)((long)param_1 + 0x1c);
  if ((iVar4 != 0) && (plVar9 = *(long **)(lVar15 + 0x48), *(short *)((long)plVar9 + 0x16) == 0)) {
    if ((int)param_1[7] + 1U < *(uint *)((long)param_1 + 0x24)) {
      iVar10 = DAT_0111a790;
      if ((pcache1_g._96_4_ != 0) &&
         (*(int *)((long)param_1 + 0x14) + (int)param_1[2] <= (int)pcache1_g._92_4_)) {
        iVar10 = pcache1_g._140_4_;
      }
      if (iVar10 == 0) goto LAB_010f4828;
    }
    lVar11 = plVar9[4];
    uVar5 = *(uint *)(lVar11 + 0x3c);
    uVar6 = 0;
    if (uVar5 != 0) {
      uVar6 = *(uint *)(plVar9 + 2) / uVar5;
    }
    plVar1 = (long *)(*(long *)(lVar11 + 0x40) + (ulong)(*(uint *)(plVar9 + 2) - uVar6 * uVar5) * 8)
    ;
    do {
      plVar13 = plVar1;
      plVar14 = (long *)*plVar13;
      plVar1 = plVar14 + 3;
    } while (plVar14 != plVar9);
    uVar16 = *(undefined8 *)(lVar11 + 0x34);
    iVar10 = *(int *)(lVar11 + 0x18);
    *plVar13 = *plVar1;
    lVar2 = plVar9[5];
    lVar3 = plVar9[6];
    *(long *)(lVar3 + 0x28) = lVar2;
    *(ulong *)(lVar11 + 0x34) = CONCAT44((int)((ulong)uVar16 >> 0x20) + -1,(int)uVar16 + -1);
    lVar7 = param_1[3];
    *(long *)(lVar2 + 0x30) = lVar3;
    plVar9[5] = 0;
    if (iVar10 == (int)lVar7) {
      *(int *)(lVar15 + 0x14) = (iVar4 - *(int *)(lVar11 + 0x1c)) + *(int *)(lVar15 + 0x14);
      goto LAB_010f48a8;
    }
    pcache1FreePage();
  }
LAB_010f4828:
  plVar9 = (long *)param_1[9];
  if (plVar9 == (long *)0x0) {
    if ((((int)param_1[7] == 0) && (pcache1_g._88_4_ != 0)) && (2 < *(uint *)((long)param_1 + 0x24))
       ) {
      if (sqlite3Hooks_0 != (code *)0x0) {
        (*sqlite3Hooks_0)();
      }
      if ((int)pcache1_g._88_4_ < 1) {
        lVar11 = (long)(int)param_1[3];
        lVar15 = (long)(int)pcache1_g._88_4_ * -0x400;
      }
      else {
        lVar11 = (long)(int)param_1[3];
        lVar15 = lVar11 * (ulong)(uint)pcache1_g._88_4_;
      }
      lVar11 = lVar11 * (ulong)*(uint *)((long)param_1 + 0x24);
      if (lVar11 <= lVar15) {
        lVar15 = lVar11;
      }
      lVar15 = sqlite3Malloc(lVar15);
      param_1[10] = lVar15;
      if (sqlite3Hooks_1 != (code *)0x0) {
        (*sqlite3Hooks_1)();
      }
      if (lVar15 == 0) {
        plVar9 = (long *)param_1[9];
        if (plVar9 == (long *)0x0) goto LAB_010f4848;
      }
      else {
        iVar8 = (*DAT_01118580)(lVar15);
        iVar4 = (int)param_1[3];
        lVar11 = param_1[2];
        iVar10 = 0;
        if (iVar4 != 0) {
          iVar10 = iVar8 / iVar4;
        }
        plVar9 = (long *)param_1[9];
        do {
          plVar1 = (long *)(lVar15 + (int)lVar11);
          iVar10 = iVar10 + -1;
          *(undefined4 *)((long)plVar1 + 0x14) = 1;
          *plVar1 = lVar15;
          plVar1[1] = (long)(plVar1 + 7);
          lVar15 = lVar15 + iVar4;
          plVar1[3] = (long)plVar9;
          plVar1[6] = 0;
          plVar9 = plVar1;
        } while (iVar10 != 0);
        plVar9 = (long *)(lVar15 + ((long)(int)lVar11 - (long)iVar4));
      }
      goto LAB_010f4830;
    }
LAB_010f4848:
    if (param_3 == 1) {
      if (sqlite3Hooks_0 != (code *)0x0) {
        (*sqlite3Hooks_0)();
      }
      lVar15 = pcache1Alloc((int)param_1[3]);
      if (sqlite3Hooks_1 != (code *)0x0) {
        (*sqlite3Hooks_1)();
      }
    }
    else {
      lVar15 = pcache1Alloc((int)param_1[3]);
    }
    if (lVar15 == 0) {
      return (long *)0x0;
    }
    plVar9 = (long *)(lVar15 + (int)param_1[2]);
    *(undefined4 *)((long)plVar9 + 0x14) = 0;
    *plVar9 = lVar15;
    plVar9[1] = (long)(plVar9 + 7);
    plVar9[6] = 0;
  }
  else {
LAB_010f4830:
    lVar15 = plVar9[3];
    plVar9[3] = 0;
    param_1[9] = lVar15;
  }
  *(int *)param_1[1] = *(int *)param_1[1] + 1;
LAB_010f48a8:
  lVar15 = param_1[7];
  uVar5 = *(uint *)((long)param_1 + 0x3c);
  puVar12 = (undefined8 *)plVar9[1];
  *(uint *)(plVar9 + 2) = param_2;
  uVar6 = 0;
  if (uVar5 != 0) {
    uVar6 = param_2 / uVar5;
  }
  *(int *)(param_1 + 7) = (int)lVar15 + 1;
  uVar6 = param_2 - uVar6 * uVar5;
  lVar15 = *(long *)(param_1[8] + (ulong)uVar6 * 8);
  plVar9[4] = (long)param_1;
  plVar9[5] = 0;
  plVar9[3] = lVar15;
  uVar5 = *(uint *)((long)param_1 + 0x2c);
  *puVar12 = 0;
  *(long **)(param_1[8] + (ulong)uVar6 * 8) = plVar9;
  if (uVar5 < param_2) {
    *(uint *)((long)param_1 + 0x2c) = param_2;
  }
  return plVar9;
}

