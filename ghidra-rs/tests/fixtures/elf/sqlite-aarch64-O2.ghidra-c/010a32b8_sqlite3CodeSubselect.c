
uint sqlite3CodeSubselect(long *param_1,char *param_2)

{
  char *pcVar1;
  int iVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  char cVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  long lVar11;
  int iVar12;
  undefined1 *puVar13;
  undefined8 *puVar14;
  undefined4 *puVar15;
  long *plVar16;
  long lVar17;
  long lVar18;
  undefined1 local_80 [4];
  uint local_7c;
  long local_78;
  int local_70;
  undefined8 local_68;
  int local_54;
  
  if ((int)param_1[6] != 0) {
    return 0;
  }
  plVar16 = (long *)param_1[2];
  lVar17 = *(long *)(param_2 + 0x20);
  if ((*(uint *)(param_2 + 4) >> 0x19 & 1) != 0) {
    sqlite3VdbeExplain(param_1,0,"REUSE SUBQUERY %d",*(undefined4 *)(lVar17 + 0x10));
    iVar6 = (int)plVar16[0x13];
    uVar4 = *(undefined4 *)(param_2 + 0x40);
    uVar3 = *(undefined4 *)(param_2 + 0x44);
    if (iVar6 < *(int *)((long)plVar16 + 0x9c)) {
      puVar15 = (undefined4 *)(plVar16[0x12] + (long)iVar6 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar6 + 1;
      *puVar15 = 0xc;
      puVar15[1] = uVar3;
      puVar15[2] = uVar4;
      puVar15[3] = 0;
      *(undefined8 *)(puVar15 + 4) = 0;
      return *(uint *)(param_2 + 0x2c);
    }
    growOp3(plVar16,0xc,uVar3,uVar4,0);
    return *(uint *)(param_2 + 0x2c);
  }
  *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x2000000;
  iVar6 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar6;
  *(int *)(param_2 + 0x44) = iVar6;
  iVar7 = (int)plVar16[0x13];
  if (iVar7 < *(int *)((long)plVar16 + 0x9c)) {
    puVar14 = (undefined8 *)(plVar16[0x12] + (long)iVar7 * 0x18);
    iVar7 = iVar7 + 1;
    *(int *)(plVar16 + 0x13) = iVar7;
    *puVar14 = 0x46;
    *(int *)(puVar14 + 1) = iVar6;
    *(undefined4 *)((long)puVar14 + 0xc) = 0;
    puVar14[2] = 0;
  }
  else {
    iVar7 = growOp3(plVar16,0x46,0,iVar6,0);
    iVar7 = iVar7 + 1;
  }
  *(int *)(param_2 + 0x40) = iVar7;
  if (((byte)param_2[4] >> 5 & 1) == 0) {
    iVar6 = (int)plVar16[0x13];
    if (iVar6 < *(int *)((long)plVar16 + 0x9c)) {
      puVar13 = (undefined1 *)(plVar16[0x12] + (long)iVar6 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar6 + 1;
      *puVar13 = 0x11;
      *(undefined8 *)(puVar13 + 9) = 0;
      *(undefined8 *)(puVar13 + 1) = 0;
      *(undefined8 *)(puVar13 + 0x10) = 0;
    }
    else {
      iVar6 = growOp3(plVar16,0x11,0,0,0);
    }
  }
  else {
    iVar6 = 0;
  }
  pcVar1 = "CORRELATED ";
  if (iVar6 != 0) {
    pcVar1 = "";
  }
  iVar7 = 1;
  sqlite3VdbeExplain(param_1,1,"%sSCALAR SUBQUERY %d",pcVar1,*(undefined4 *)(lVar17 + 0x10));
  cVar5 = *param_2;
  if (cVar5 == -0x77) {
    iVar7 = **(int **)(lVar17 + 0x20);
  }
  local_68 = 0;
  local_78 = 0;
  local_7c = (int)param_1[7] + 1;
  iVar12 = (int)param_1[7] + iVar7;
  local_70 = 0;
  *(int *)(param_1 + 7) = iVar12;
  if (cVar5 == -0x77) {
    iVar2 = (int)plVar16[0x13];
    local_78 = (ulong)local_7c << 0x20;
    local_80[0] = 10;
    local_70 = iVar7;
    if (*(int *)((long)plVar16 + 0x9c) <= iVar2) {
      uVar9 = 0x49;
      goto LAB_010a354c;
    }
    puVar14 = (undefined8 *)(plVar16[0x12] + (long)iVar2 * 0x18);
    *(int *)(plVar16 + 0x13) = iVar2 + 1;
    *puVar14 = 0x49;
    *(uint *)(puVar14 + 1) = local_7c;
    *(int *)((long)puVar14 + 0xc) = iVar12;
LAB_010a3524:
    puVar14[2] = 0;
  }
  else {
    iVar7 = (int)plVar16[0x13];
    local_80[0] = 3;
    if (iVar7 < *(int *)((long)plVar16 + 0x9c)) {
      puVar14 = (undefined8 *)(plVar16[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar7 + 1;
      *puVar14 = 0x46;
      *(uint *)(puVar14 + 1) = local_7c;
      *(undefined4 *)((long)puVar14 + 0xc) = 0;
      goto LAB_010a3524;
    }
    uVar9 = 0x46;
    iVar12 = 0;
LAB_010a354c:
    growOp3(plVar16,uVar9,0,local_7c,iVar12);
  }
  lVar18 = *param_1;
  if (*(long *)(lVar17 + 0x60) != 0) {
    local_54 = 0;
    iVar7 = sqlite3GetInt32("0",&local_54);
    uVar9 = 0x4a;
    if (iVar7 != 0) {
      uVar9 = 0x48;
    }
    puVar14 = (undefined8 *)sqlite3DbMallocRawNN(lVar18,uVar9);
    uVar9 = 0;
    if (puVar14 != (undefined8 *)0x0) {
      puVar14[8] = 0;
      puVar14[1] = 0;
      *puVar14 = 0;
      puVar14[3] = 0;
      puVar14[2] = 0;
      *(undefined1 *)puVar14 = 0x9a;
      puVar14[5] = 0;
      puVar14[4] = 0;
      puVar14[7] = 0;
      puVar14[6] = 0;
      *(undefined2 *)((long)puVar14 + 0x32) = 0xffff;
      if (iVar7 == 0) {
        *(undefined2 *)(puVar14 + 9) = 0x30;
        puVar14[1] = puVar14 + 9;
      }
      else {
        uVar4 = 0x20800400;
        if (local_54 != 0) {
          uVar4 = 0x10800400;
        }
        *(undefined4 *)((long)puVar14 + 4) = uVar4;
        *(int *)(puVar14 + 1) = local_54;
      }
      *(undefined4 *)(puVar14 + 5) = 1;
      *(undefined1 *)((long)puVar14 + 1) = 0x43;
      lVar11 = *(long *)(*(long *)(lVar17 + 0x60) + 0x10);
      if (lVar11 == 0) {
        uVar9 = 0;
      }
      else {
        uVar9 = exprDup(lVar18,lVar11,0,0);
      }
      uVar9 = sqlite3PExpr(param_1,0x34,uVar9,puVar14);
    }
    lVar11 = *(long *)(lVar17 + 0x60);
    if (*(long *)(lVar11 + 0x10) != 0) {
      sqlite3ExprDeleteNN(lVar18);
      lVar11 = *(long *)(lVar17 + 0x60);
    }
    *(undefined8 *)(lVar11 + 0x10) = uVar9;
    goto LAB_010a37b4;
  }
  local_54 = 0;
  iVar7 = sqlite3GetInt32("1",&local_54);
  uVar9 = 0x4a;
  if (iVar7 != 0) {
    uVar9 = 0x48;
  }
  puVar14 = (undefined8 *)sqlite3DbMallocRawNN(lVar18,uVar9);
  if (puVar14 == (undefined8 *)0x0) {
    puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
    if (puVar10 != (undefined8 *)0x0) {
      puVar10[8] = 0;
      puVar10[1] = 0;
      *puVar10 = 0;
      puVar10[3] = 0;
      puVar10[2] = 0;
      *(undefined1 *)puVar10 = 0x93;
      puVar10[5] = 0;
      puVar10[4] = 0;
      puVar10[7] = 0;
      puVar10[6] = 0;
      *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
      goto LAB_010a3774;
    }
  }
  else {
    puVar14[8] = 0;
    puVar14[1] = 0;
    *puVar14 = 0;
    puVar14[3] = 0;
    puVar14[2] = 0;
    *(undefined1 *)puVar14 = 0x9a;
    puVar14[5] = 0;
    puVar14[4] = 0;
    puVar14[7] = 0;
    puVar14[6] = 0;
    *(undefined2 *)((long)puVar14 + 0x32) = 0xffff;
    if (iVar7 == 0) {
      *(undefined2 *)(puVar14 + 9) = 0x31;
      puVar14[1] = puVar14 + 9;
    }
    else {
      uVar4 = 0x20800400;
      if (local_54 != 0) {
        uVar4 = 0x10800400;
      }
      *(undefined4 *)((long)puVar14 + 4) = uVar4;
      *(int *)(puVar14 + 1) = local_54;
    }
    *(undefined4 *)(puVar14 + 5) = 1;
    puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
    if (puVar10 == (undefined8 *)0x0) {
      sqlite3ExprDeleteNN(*param_1,puVar14);
    }
    else {
      puVar10[8] = 0;
      puVar10[1] = 0;
      *puVar10 = 0;
      puVar10[3] = 0;
      puVar10[2] = 0;
      *(undefined1 *)puVar10 = 0x93;
      puVar10[5] = 0;
      puVar10[4] = 0;
      puVar10[7] = 0;
      puVar10[6] = 0;
      *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
      puVar10[2] = puVar14;
      *(uint *)((long)puVar10 + 4) = *(uint *)((long)puVar14 + 4) & 0x200104;
LAB_010a3774:
      exprSetHeight(puVar10);
      if (*(int *)(*param_1 + 0x94) < *(int *)(puVar10 + 5)) {
        sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      }
    }
  }
  *(undefined8 **)(lVar17 + 0x60) = puVar10;
LAB_010a37b4:
  *(undefined4 *)(lVar17 + 8) = 0;
  iVar7 = sqlite3Select(param_1,lVar17,local_80);
  uVar8 = local_7c;
  if (iVar7 == 0) {
    *(uint *)(param_2 + 0x2c) = local_7c;
    iVar7 = (int)plVar16[0x13];
    if (iVar6 != 0) {
      if (*(char *)(*plVar16 + 99) == '\0') {
        iVar12 = iVar7 + -1;
        if (-1 < iVar6) {
          iVar12 = iVar6;
        }
        puVar13 = (undefined1 *)(plVar16[0x12] + (long)iVar12 * 0x18);
      }
      else {
        puVar13 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar13 + 8) = iVar7;
    }
    uVar4 = *(undefined4 *)(param_2 + 0x44);
    if (iVar7 < *(int *)((long)plVar16 + 0x9c)) {
      puVar15 = (undefined4 *)(plVar16[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar16 + 0x13) = iVar7 + 1;
      *puVar15 = 0x42;
      puVar15[1] = uVar4;
      *(undefined8 *)(puVar15 + 2) = 0;
      *(undefined8 *)(puVar15 + 4) = 0;
    }
    else {
      growOp3(plVar16,0x42,uVar4,0,0);
    }
    iVar6 = (int)plVar16[0x13] + -1;
    if (*(char *)(*plVar16 + 99) == '\0') {
      iVar7 = iVar6;
      if (0 < *(int *)(param_2 + 0x40)) {
        iVar7 = *(int *)(param_2 + 0x40) + -1;
      }
      puVar13 = (undefined1 *)(plVar16[0x12] + (long)iVar7 * 0x18);
    }
    else {
      puVar13 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar13 + 4) = iVar6;
    *(undefined1 *)((long)param_1 + 0x1f) = 0;
    *(undefined4 *)(param_1 + 5) = 0;
  }
  else if ((int)param_1[6] == 0) {
    uVar8 = 0;
  }
  else {
    cVar5 = *param_2;
    uVar8 = 0;
    *param_2 = -0x4b;
    param_2[2] = cVar5;
  }
  return uVar8;
}

