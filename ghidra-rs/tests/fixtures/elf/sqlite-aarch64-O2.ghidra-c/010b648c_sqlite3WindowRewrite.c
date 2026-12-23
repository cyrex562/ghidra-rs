
int sqlite3WindowRewrite(long *param_1,long param_2)

{
  undefined4 uVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  undefined8 *puVar7;
  int *piVar8;
  long lVar9;
  int *piVar10;
  uint uVar11;
  undefined8 uVar12;
  int *piVar13;
  uint uVar14;
  long lVar15;
  long *plVar16;
  long lVar17;
  long *plVar18;
  long lVar19;
  long lVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined8 uVar23;
  undefined8 uVar24;
  undefined8 uVar25;
  undefined8 uVar26;
  undefined8 uVar27;
  undefined8 uVar28;
  undefined8 uVar29;
  long *local_f0;
  code *pcStack_e8;
  code *local_e0;
  code *local_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  long local_c0;
  long lStack_b8;
  int *local_b0;
  undefined8 *local_a8;
  undefined8 uStack_a0;
  long *local_98;
  code *pcStack_90;
  code *local_88;
  undefined8 local_80;
  undefined8 local_78;
  long *local_70;
  
  lVar17 = *(long *)(param_2 + 0x70);
  if (((lVar17 == 0) || (*(long *)(param_2 + 0x50) != 0)) ||
     (uVar14 = *(uint *)(param_2 + 4), (uVar14 >> 0x14 & 1) != 0)) {
    return 0;
  }
  lVar20 = param_1[2];
  if (lVar20 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar20 = sqlite3VdbeCreate(param_1);
    lVar17 = *(long *)(param_2 + 0x70);
    uVar14 = *(uint *)(param_2 + 4);
  }
  lVar15 = *param_1;
  plVar18 = (long *)(param_2 + 0x28);
  lVar2 = *plVar18;
  uVar21 = *(undefined8 *)(param_2 + 0x30);
  uVar12 = *(undefined8 *)(param_2 + 0x38);
  uVar22 = *(undefined8 *)(param_2 + 0x40);
  if (lVar15 == 0) {
    puVar5 = (undefined8 *)sqlite3Malloc(0x68);
    if (puVar5 == (undefined8 *)0x0) {
      return 7;
    }
  }
  else {
    puVar5 = (undefined8 *)sqlite3DbMallocRawNN(lVar15,0x68);
    if (puVar5 == (undefined8 *)0x0) {
      lVar17 = *(long *)(lVar15 + 0x158);
      if (lVar17 != 0) {
        *(undefined4 *)(lVar17 + 0x18) = 7;
        *(int *)(lVar17 + 0x30) = *(int *)(lVar17 + 0x30) + 1;
      }
      return 7;
    }
  }
  puVar5[0xc] = 0;
  puVar5[1] = 0;
  *puVar5 = 0;
  puVar5[3] = 0;
  puVar5[2] = 0;
  puVar5[5] = 0;
  puVar5[4] = 0;
  puVar5[7] = 0;
  puVar5[6] = 0;
  puVar5[9] = 0;
  puVar5[8] = 0;
  puVar5[0xb] = 0;
  puVar5[10] = 0;
  pcStack_e8 = agginfoPersistExprCb;
  local_d0 = 0;
  uStack_c8 = 0;
  local_e0 = sqlite3SelectWalkNoop;
  local_d8 = (code *)0x0;
  local_f0 = param_1;
  sqlite3WalkSelect(&local_f0,param_2);
  uVar11 = *(uint *)(param_2 + 4);
  if ((uVar11 >> 3 & 1) == 0) {
    piVar13 = *(int **)(param_2 + 0x48);
    pcStack_e8 = disallowAggregatesInOrderByCb;
    local_e0 = (code *)0x0;
    if ((piVar13 != (int *)0x0) && (iVar4 = *piVar13, 0 < iVar4)) {
      plVar16 = (long *)(piVar13 + 2);
      for (; ((*plVar16 == 0 || (iVar3 = walkExpr(&local_f0), iVar3 == 0)) && (1 < iVar4));
          iVar4 = iVar4 + -1) {
        plVar16 = plVar16 + 3;
      }
      uVar11 = *(uint *)(param_2 + 4);
    }
  }
  *(uint *)(param_2 + 4) = uVar11 & 0xfffffff7 | 0x100000;
  *(undefined8 *)(param_2 + 0x30) = 0;
  *plVar18 = 0;
  *(undefined8 *)(param_2 + 0x40) = 0;
  *(undefined8 *)(param_2 + 0x38) = 0;
  uVar6 = exprListAppendList(param_1,0,*(undefined8 *)(lVar17 + 0x10),1);
  piVar13 = (int *)exprListAppendList(param_1,uVar6,*(undefined8 *)(lVar17 + 0x18),1);
  if ((piVar13 != (int *)0x0) && (piVar8 = *(int **)(param_2 + 0x48), piVar8 != (int *)0x0)) {
    iVar4 = *piVar13;
    if (*piVar8 <= iVar4) {
      *piVar13 = *piVar8;
      iVar3 = sqlite3ExprListCompare(piVar13,piVar8,0xffffffff);
      if (iVar3 == 0) {
        if (*(long *)(param_2 + 0x48) != 0) {
          exprListDeleteNN(lVar15);
        }
        *(undefined8 *)(param_2 + 0x48) = 0;
      }
      *piVar13 = iVar4;
    }
  }
  iVar4 = *(int *)((long)param_1 + 0x34);
  local_88 = selectWindowRewriteSelectCb;
  local_80 = 0;
  *(int *)(lVar17 + 0x58) = iVar4;
  *(int *)((long)param_1 + 0x34) = iVar4 + 4;
  uStack_a0 = 0;
  pcStack_90 = selectWindowRewriteExprCb;
  piVar8 = *(int **)(param_2 + 0x20);
  local_b0 = (int *)0x0;
  local_78 = 0;
  if ((piVar8 == (int *)0x0) || (iVar4 = *piVar8, iVar4 < 1)) {
    local_b0 = (int *)0x0;
  }
  else {
    plVar16 = (long *)(piVar8 + 2);
    local_c0 = lVar17;
    lStack_b8 = lVar2;
    local_a8 = puVar5;
    local_98 = param_1;
    local_70 = &local_c0;
    for (; ((*plVar16 == 0 || (iVar3 = walkExpr(&local_98), iVar3 == 0)) && (1 < iVar4));
        iVar4 = iVar4 + -1) {
      plVar16 = plVar16 + 3;
    }
  }
  uStack_a0 = 0;
  pcStack_90 = selectWindowRewriteExprCb;
  piVar8 = *(int **)(param_2 + 0x48);
  local_88 = selectWindowRewriteSelectCb;
  local_80 = 0;
  local_78 = 0;
  local_c0 = lVar17;
  lStack_b8 = lVar2;
  local_a8 = puVar5;
  local_98 = param_1;
  local_70 = &local_c0;
  if (piVar8 != (int *)0x0) {
    iVar4 = *piVar8;
    if (0 < iVar4) {
      plVar16 = (long *)(piVar8 + 2);
      for (; ((*plVar16 == 0 || (iVar3 = walkExpr(&local_98), iVar3 == 0)) && (1 < iVar4));
          iVar4 = iVar4 + -1) {
        plVar16 = plVar16 + 3;
      }
    }
  }
  if (local_b0 == (int *)0x0) {
    iVar4 = 0;
  }
  else {
    iVar4 = *local_b0;
  }
  *(int *)(lVar17 + 0x78) = iVar4;
  uVar6 = exprListAppendList(param_1,local_b0,*(undefined8 *)(lVar17 + 0x10),0);
  piVar8 = (int *)exprListAppendList(param_1,uVar6,*(undefined8 *)(lVar17 + 0x18),0);
  lVar19 = lVar17;
  do {
    piVar10 = *(int **)(*(long *)(lVar19 + 0x70) + 0x20);
    if ((*(byte *)(*(long *)(lVar19 + 0x50) + 6) >> 4 & 1) == 0) {
      if (piVar8 == (int *)0x0) {
        iVar4 = 0;
      }
      else {
        iVar4 = *piVar8;
      }
      *(int *)(lVar19 + 0x7c) = iVar4;
      piVar8 = (int *)exprListAppendList(param_1,piVar8,piVar10,0);
      lVar9 = *(long *)(lVar19 + 0x48);
    }
    else {
      local_80 = 0;
      local_78 = 0;
      uStack_a0 = 0;
      pcStack_90 = selectWindowRewriteExprCb;
      local_88 = selectWindowRewriteSelectCb;
      local_70 = &local_c0;
      local_c0 = lVar17;
      lStack_b8 = lVar2;
      local_b0 = piVar8;
      local_a8 = puVar5;
      local_98 = param_1;
      if (piVar10 != (int *)0x0) {
        iVar4 = *piVar10;
        if (0 < iVar4) {
          plVar16 = (long *)(piVar10 + 2);
          for (; ((*plVar16 == 0 || (iVar3 = walkExpr(&local_98), iVar3 == 0)) && (1 < iVar4));
              iVar4 = iVar4 + -1) {
            plVar16 = plVar16 + 3;
          }
        }
      }
      if (local_b0 == (int *)0x0) {
        iVar4 = 0;
      }
      else {
        iVar4 = *local_b0;
      }
      *(int *)(lVar19 + 0x7c) = iVar4;
      *(undefined1 *)(lVar19 + 0x8c) = 1;
      lVar9 = *(long *)(lVar19 + 0x48);
      piVar8 = local_b0;
    }
    if (lVar9 != 0) {
      uVar6 = exprDup(lVar15,lVar9,0,0);
      if (piVar8 == (int *)0x0) {
        piVar8 = (int *)sqlite3ExprListAppendNew(*param_1,uVar6);
      }
      else {
        iVar4 = *piVar8;
        if (iVar4 < piVar8[1]) {
          *piVar8 = iVar4 + 1;
          (piVar8 + (long)iVar4 * 6 + 4)[0] = 0;
          (piVar8 + (long)iVar4 * 6 + 4)[1] = 0;
          (piVar8 + (long)iVar4 * 6 + 6)[0] = 0;
          (piVar8 + (long)iVar4 * 6 + 6)[1] = 0;
          *(undefined8 *)(piVar8 + (long)iVar4 * 6 + 2) = uVar6;
        }
        else {
          piVar8 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar8);
        }
      }
    }
    iVar4 = (int)param_1[7] + 1;
    iVar3 = (int)param_1[7] + 2;
    *(int *)(lVar19 + 0x5c) = iVar4;
    *(int *)(param_1 + 7) = iVar3;
    *(int *)(lVar19 + 0x60) = iVar3;
    iVar3 = *(int *)(lVar20 + 0x98);
    if (iVar3 < *(int *)(lVar20 + 0x9c)) {
      puVar7 = (undefined8 *)(*(long *)(lVar20 + 0x90) + (long)iVar3 * 0x18);
      *(int *)(lVar20 + 0x98) = iVar3 + 1;
      *puVar7 = 0x49;
      *(int *)(puVar7 + 1) = iVar4;
      *(undefined4 *)((long)puVar7 + 0xc) = 0;
      puVar7[2] = 0;
      lVar19 = *(long *)(lVar19 + 0x40);
    }
    else {
      growOp3(lVar20,0x49,0,iVar4,0);
      lVar19 = *(long *)(lVar19 + 0x40);
    }
  } while (lVar19 != 0);
  if (piVar8 == (int *)0x0) {
    local_98 = (long *)((ulong)local_98 & 0xffffffff00000000);
    iVar4 = sqlite3GetInt32("0",&local_98);
    uVar6 = 0x4a;
    if (iVar4 != 0) {
      uVar6 = 0x48;
    }
    puVar7 = (undefined8 *)sqlite3DbMallocRawNN(lVar15,uVar6);
    if (puVar7 != (undefined8 *)0x0) {
      puVar7[8] = 0;
      puVar7[1] = 0;
      *puVar7 = 0;
      puVar7[3] = 0;
      puVar7[2] = 0;
      *(undefined1 *)puVar7 = 0x9a;
      puVar7[5] = 0;
      puVar7[4] = 0;
      puVar7[7] = 0;
      puVar7[6] = 0;
      *(undefined2 *)((long)puVar7 + 0x32) = 0xffff;
      if (iVar4 == 0) {
        *(undefined2 *)(puVar7 + 9) = 0x30;
        puVar7[1] = puVar7 + 9;
      }
      else {
        uVar1 = 0x20800400;
        if ((int)local_98 != 0) {
          uVar1 = 0x10800400;
        }
        *(undefined4 *)((long)puVar7 + 4) = uVar1;
        *(int *)(puVar7 + 1) = (int)local_98;
      }
      *(undefined4 *)(puVar7 + 5) = 1;
    }
    piVar8 = (int *)sqlite3ExprListAppendNew(*param_1);
  }
  lVar17 = sqlite3SelectNew(param_1,piVar8,lVar2,uVar21,uVar12,uVar22,piVar13,0,0);
  puVar7 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x78);
  if (puVar7 == (undefined8 *)0x0) {
    *plVar18 = 0;
    if (lVar17 != 0) {
      clearSelect(lVar15,lVar17,1);
    }
LAB_010b6bdc:
    iVar4 = 0;
  }
  else {
    *puVar7 = 0x100000001;
    puVar7[10] = 0;
    puVar7[9] = 0;
    puVar7[2] = 0;
    puVar7[1] = 0;
    puVar7[4] = 0;
    puVar7[3] = 0;
    puVar7[8] = 0;
    puVar7[7] = 0;
    puVar7[0xc] = 0;
    puVar7[0xb] = 0;
    puVar7[0xe] = 0;
    puVar7[0xd] = 0;
    puVar7[6] = 0;
    puVar7[5] = 0;
    *(undefined4 *)(puVar7 + 9) = 0xffffffff;
    puVar7[2] = 0;
    puVar7[3] = 0;
    *plVar18 = (long)puVar7;
    puVar7[6] = lVar17;
    sqlite3SrcListAssignCursors(param_1,puVar7);
    *(uint *)(lVar17 + 4) = *(uint *)(lVar17 + 4) | 0x8000040;
    puVar7 = (undefined8 *)sqlite3ResultSetOfSelect(param_1,lVar17,0x40);
    *(uint *)(lVar17 + 4) = *(uint *)(lVar17 + 4) | uVar14 & 8;
    if (puVar7 != (undefined8 *)0x0) {
      uVar21 = puVar7[6];
      uVar23 = puVar7[9];
      uVar6 = puVar7[8];
      uVar12 = puVar7[0xc];
      uVar25 = puVar7[0xb];
      uVar24 = puVar7[10];
      puVar5[7] = puVar7[7];
      puVar5[6] = uVar21;
      uVar29 = puVar7[3];
      uVar28 = puVar7[2];
      uVar22 = puVar7[5];
      uVar21 = puVar7[4];
      uVar27 = puVar7[1];
      uVar26 = *puVar7;
      puVar5[0xc] = uVar12;
      puVar5[1] = uVar27;
      *puVar5 = uVar26;
      puVar5[3] = uVar29;
      puVar5[2] = uVar28;
      puVar5[5] = uVar22;
      puVar5[4] = uVar21;
      puVar5[9] = uVar23;
      puVar5[8] = uVar6;
      puVar5[0xb] = uVar25;
      puVar5[10] = uVar24;
      *(uint *)(puVar5 + 6) = *(uint *)(puVar5 + 6) | 0x4000;
      local_f0 = (long *)0x0;
      *(undefined8 **)(*plVar18 + 0x28) = puVar5;
      pcStack_e8 = sqlite3WindowExtraAggFuncDepth;
      local_e0 = sqlite3WalkerDepthIncrease;
      uStack_c8 = 0;
      local_d0 = 0;
      local_d8 = sqlite3WalkerDepthDecrease;
      sqlite3WalkSelect(&local_f0,lVar17);
      puVar5 = puVar7;
      goto LAB_010b6bdc;
    }
    iVar4 = 7;
  }
  if (*(char *)(lVar15 + 99) != '\0') {
    iVar4 = 7;
  }
  if (*param_1 == 0) {
    plVar18 = (long *)sqlite3Malloc(0x18);
  }
  else {
    plVar18 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
  }
  if (plVar18 != (long *)0x0) {
    *plVar18 = param_1[0x30];
    param_1[0x30] = (long)plVar18;
    plVar18[1] = (long)puVar5;
    plVar18[2] = (long)sqlite3DbFree;
    goto LAB_010b6cd4;
  }
  lVar17 = *param_1;
  if (lVar17 != 0) {
    if (*(long *)(lVar17 + 0x2f8) != 0) {
      measureAllocationSize(lVar17,puVar5);
      goto LAB_010b6cd4;
    }
    if (puVar5 < *(undefined8 **)(lVar17 + 0x1e8)) {
      if (*(undefined8 **)(lVar17 + 0x1d8) <= puVar5) {
        *puVar5 = *(undefined8 *)(lVar17 + 0x1d0);
        *(undefined8 **)(lVar17 + 0x1d0) = puVar5;
        goto LAB_010b6cd4;
      }
      if (*(undefined8 **)(lVar17 + 0x1e0) <= puVar5) {
        *puVar5 = *(undefined8 *)(lVar17 + 0x1c0);
        *(undefined8 **)(lVar17 + 0x1c0) = puVar5;
        goto LAB_010b6cd4;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)(puVar5);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar5);
LAB_010b6cd4:
  if (iVar4 == 0) {
    return 0;
  }
  if ((int)param_1[6] != 0) {
    return iVar4;
  }
  if (*param_1 == 0) {
    return iVar4;
  }
  lVar17 = *(long *)(*param_1 + 0x158);
  if (lVar17 == 0) {
    return iVar4;
  }
  *(undefined4 *)(lVar17 + 0x18) = 7;
  *(int *)(lVar17 + 0x30) = *(int *)(lVar17 + 0x30) + 1;
  return iVar4;
}

