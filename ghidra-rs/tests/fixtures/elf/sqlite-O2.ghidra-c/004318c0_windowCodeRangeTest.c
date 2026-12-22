
void windowCodeRangeTest(long *param_1,int param_2,ulong param_3,undefined4 param_4,
                        undefined4 param_5,undefined4 param_6)

{
  char cVar1;
  int iVar2;
  long *plVar3;
  long lVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  long lVar8;
  long *plVar9;
  byte bVar10;
  undefined1 *puVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  bool bVar15;
  int local_54;
  
  plVar3 = (long *)*param_1;
  plVar9 = (long *)plVar3[2];
  if (plVar9 == (long *)0x0) {
    if ((plVar3[0x14] == 0) && ((*(byte *)(*plVar3 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)plVar3 + 0x23) = 1;
    }
    plVar9 = (long *)sqlite3VdbeCreate(plVar3);
    param_3 = param_3 & 0xffffffff;
  }
  lVar8 = param_1[1];
  iVar13 = (int)plVar3[7];
  lVar4 = *(long *)(lVar8 + 0x18);
  cVar1 = *(char *)((long)plVar3 + 0x1f);
  if (cVar1 == '\0') {
    iVar13 = iVar13 + 1;
    iVar12 = iVar13;
LAB_00431d97:
    iVar13 = iVar13 + 1;
    iVar14 = iVar13;
  }
  else {
    bVar10 = cVar1 - 1;
    *(byte *)((long)plVar3 + 0x1f) = bVar10;
    iVar12 = *(int *)((long)plVar3 + (ulong)bVar10 * 4 + 200);
    if (bVar10 == 0) goto LAB_00431d97;
    *(byte *)((long)plVar3 + 0x1f) = cVar1 - 2U;
    iVar14 = *(int *)((long)plVar3 + (ulong)(byte)(cVar1 - 2U) * 4 + 200);
  }
  iVar2 = *(int *)((long)plVar3 + 0x44);
  iVar13 = iVar13 + 1;
  lVar7 = *param_1;
  *(int *)(plVar3 + 7) = iVar13;
  iVar5 = iVar2 + -1;
  *(int *)((long)plVar3 + 0x44) = iVar5;
  windowReadPeerValues_isra_0(lVar7,lVar8,param_3,iVar12);
  windowReadPeerValues_isra_0(*param_1,param_1[1],param_5,iVar14);
  bVar10 = *(byte *)(lVar4 + 0x18);
  if ((bVar10 & 1) == 0) {
    local_54 = 0x6a;
    bVar15 = param_2 == 0x39;
LAB_0043199a:
    iVar6 = (int)plVar9[0x13];
    if ((bVar10 & 2) == 0) goto LAB_004319a9;
LAB_00431c00:
    if (iVar6 < *(int *)((long)plVar9 + 0x9c)) {
      *(int *)(plVar9 + 0x13) = iVar6 + 1;
      lVar7 = (long)iVar6;
      lVar8 = plVar9[0x12];
      *(int *)(lVar8 + 4 + lVar7 * 0x18) = iVar12;
      *(undefined8 *)(lVar8 + 8 + lVar7 * 0x18) = 0;
      *(undefined8 *)(lVar8 + 0x10 + lVar7 * 0x18) = 0;
      *(undefined4 *)(lVar8 + lVar7 * 0x18) = 0x33;
    }
    else {
      iVar6 = growOp3(plVar9,0x33,iVar12,0,0);
    }
    if (param_2 == 0x37) {
      sqlite3VdbeAddOp3(plVar9,0x32,iVar14,param_6,0);
    }
    else if (param_2 == 0x39) {
      sqlite3VdbeAddOp3(plVar9,0xb,0,param_6,0);
    }
    else if (param_2 == 0x36) {
      sqlite3VdbeAddOp3(plVar9,0x33,iVar14,param_6,0);
    }
    sqlite3VdbeAddOp3(plVar9,0xb,0,iVar5,0);
    if (iVar6 < 0) {
      iVar6 = (int)plVar9[0x13] + -1;
    }
    puVar11 = &dummy_68;
    if (*(char *)(*plVar9 + 99) == '\0') {
      puVar11 = (undefined1 *)(plVar9[0x12] + (long)iVar6 * 0x18);
    }
    *(int *)(puVar11 + 8) = (int)plVar9[0x13];
    sqlite3VdbeAddOp3(plVar9,0x32,iVar14,param_6,0);
    iVar6 = (int)plVar9[0x13];
    if ((9UL >> ((ulong)(param_2 - 0x36) & 0x3f) & 1) == 0) goto LAB_004319a9;
    puVar11 = &dummy_68;
    if (*(char *)(*plVar9 + 99) == '\0') {
      puVar11 = (undefined1 *)(plVar9[0x12] + (long)(iVar6 + -1) * 0x18);
    }
    *(int *)(puVar11 + 8) = iVar5;
    if (*(int *)((long)plVar9 + 0x9c) <= iVar6) goto LAB_00431d40;
  }
  else {
    bVar15 = false;
    local_54 = 0x6b;
    if (param_2 == 0x36) {
      param_2 = 0x38;
      goto LAB_0043199a;
    }
    if (param_2 == 0x39) {
      param_2 = 0x37;
      goto LAB_0043199a;
    }
    iVar6 = (int)plVar9[0x13];
    param_2 = 0x39;
    if ((bVar10 & 2) != 0) goto LAB_00431c00;
LAB_004319a9:
    if (*(int *)((long)plVar9 + 0x9c) <= iVar6) {
LAB_00431d40:
      iVar6 = growOp3(plVar9,0x74,0,iVar13,0);
      goto LAB_004319ed;
    }
  }
  *(int *)(plVar9 + 0x13) = iVar6 + 1;
  lVar7 = (long)iVar6;
  lVar8 = plVar9[0x12];
  *(int *)(lVar8 + 8 + lVar7 * 0x18) = iVar13;
  *(undefined4 *)(lVar8 + 0xc + lVar7 * 0x18) = 0;
  *(undefined8 *)(lVar8 + 0x10 + lVar7 * 0x18) = 0;
  *(undefined8 *)(lVar8 + lVar7 * 0x18) = 0x74;
LAB_004319ed:
  sqlite3VdbeChangeP4(plVar9,iVar6,"",0xffffffff);
  iVar5 = (int)plVar9[0x13];
  if (iVar5 < *(int *)((long)plVar9 + 0x9c)) {
    *(int *)(plVar9 + 0x13) = iVar5 + 1;
    lVar7 = (long)iVar5;
    lVar8 = plVar9[0x12];
    *(int *)(lVar8 + 4 + lVar7 * 0x18) = iVar13;
    *(undefined4 *)(lVar8 + 8 + lVar7 * 0x18) = 0;
    *(int *)(lVar8 + 0xc + lVar7 * 0x18) = iVar12;
    *(undefined8 *)(lVar8 + 0x10 + lVar7 * 0x18) = 0;
    *(undefined4 *)(lVar8 + lVar7 * 0x18) = 0x39;
  }
  else {
    iVar5 = growOp3(plVar9,0x39,iVar13,0,iVar12);
  }
  if ((bVar15) || ((param_2 == 0x37 && (local_54 == 0x6b)))) {
    sqlite3VdbeAddOp3(plVar9,param_2,iVar14,param_6,iVar12);
  }
  sqlite3VdbeAddOp3(plVar9,local_54,param_4,iVar12,iVar12);
  if (iVar5 < 0) {
    iVar5 = (int)plVar9[0x13] + -1;
  }
  puVar11 = &dummy_68;
  if (*(char *)(*plVar9 + 99) == '\0') {
    puVar11 = (undefined1 *)(plVar9[0x12] + (long)iVar5 * 0x18);
  }
  *(int *)(puVar11 + 8) = (int)plVar9[0x13];
  sqlite3VdbeAddOp3(plVar9,param_2,iVar14,param_6,iVar12);
  lVar8 = sqlite3ExprCollSeq(plVar3,*(undefined8 *)(lVar4 + 8));
  if (lVar8 == 0) {
    lVar8 = *(long *)(*plVar3 + 0x10);
  }
  if (*(char *)(*plVar9 + 99) == '\0') {
    lVar4 = (long)(int)plVar9[0x13] * 3 + -3;
    lVar7 = plVar9[0x12];
    *(undefined1 *)(lVar7 + 1 + lVar4 * 8) = 0xfe;
    *(long *)(lVar7 + 0x10 + lVar4 * 8) = lVar8;
  }
  iVar13 = (int)plVar9[0x13];
  if (0 < iVar13) {
    *(undefined2 *)(plVar9[0x12] + ((long)iVar13 * 3 + -3) * 8 + 2) = 0x80;
  }
  lVar8 = plVar9[3];
  if (*(int *)(lVar8 + 0x44) + *(int *)(lVar8 + 0x48) < 0) {
    resizeResolveLabel(lVar8,plVar9);
  }
  else {
    *(int *)(*(long *)(lVar8 + 0x50) + (long)-iVar2 * 4) = iVar13;
  }
  if (iVar12 != 0) {
    bVar10 = *(byte *)((long)plVar3 + 0x1f);
    if (7 < bVar10) {
      return;
    }
    *(byte *)((long)plVar3 + 0x1f) = bVar10 + 1;
    *(int *)((long)plVar3 + (ulong)bVar10 * 4 + 200) = iVar12;
  }
  if (iVar14 != 0) {
    bVar10 = *(byte *)((long)plVar3 + 0x1f);
    if (bVar10 < 8) {
      *(byte *)((long)plVar3 + 0x1f) = bVar10 + 1;
      *(int *)((long)plVar3 + (ulong)bVar10 * 4 + 200) = iVar14;
    }
  }
  return;
}

