
void windowCodeRangeTest(undefined8 *param_1,int param_2,undefined4 param_3,undefined4 param_4,
                        undefined4 param_5,undefined4 param_6)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  char cVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  undefined8 uVar8;
  int iVar9;
  int iVar10;
  undefined4 *puVar11;
  long lVar12;
  int iVar13;
  long lVar14;
  undefined8 *puVar15;
  undefined1 *puVar16;
  undefined1 uVar17;
  undefined4 uVar18;
  long *plVar19;
  long *plVar20;
  int iVar21;
  int iVar22;
  
  plVar19 = (long *)*param_1;
  plVar20 = (long *)plVar19[2];
  if (plVar20 == (long *)0x0) {
    if ((plVar19[0x14] == 0) && ((*(byte *)(*plVar19 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)plVar19 + 0x23) = 1;
    }
    plVar20 = (long *)sqlite3VdbeCreate(plVar19);
  }
  cVar4 = *(char *)((long)plVar19 + 0x1f);
  lVar14 = *(long *)(param_1[1] + 0x18);
  if (cVar4 == '\0') {
    iVar21 = (int)plVar19[7] + 1;
    *(int *)(plVar19 + 7) = iVar21;
LAB_010d3ee4:
    iVar22 = (int)plVar19[7] + 1;
    iVar10 = iVar22;
  }
  else {
    *(byte *)((long)plVar19 + 0x1f) = cVar4 - 1U;
    iVar21 = *(int *)((long)plVar19 + (ulong)(byte)(cVar4 - 1U) * 4 + 200);
    if (cVar4 == '\x01') goto LAB_010d3ee4;
    *(byte *)((long)plVar19 + 0x1f) = cVar4 - 2U;
    iVar22 = *(int *)((long)plVar19 + (ulong)(byte)(cVar4 - 2U) * 4 + 200);
    iVar10 = (int)plVar19[7];
  }
  iVar2 = *(int *)((long)plVar19 + 0x44);
  iVar10 = iVar10 + 1;
  *(int *)(plVar19 + 7) = iVar10;
  iVar7 = iVar2 + -1;
  *(int *)((long)plVar19 + 0x44) = iVar7;
  windowReadPeerValues(param_1,param_3,iVar21);
  windowReadPeerValues(param_1,param_5,iVar22);
  iVar13 = 0x38;
  if (param_2 != 0x36) {
    iVar13 = 0x39;
  }
  bVar5 = *(byte *)(lVar14 + 0x18);
  iVar6 = 0x37;
  if (param_2 != 0x39) {
    iVar6 = iVar13;
  }
  uVar17 = 0x6a;
  iVar13 = param_2;
  if ((bVar5 & 1) != 0) {
    uVar17 = 0x6b;
    iVar13 = iVar6;
  }
  if ((bVar5 >> 1 & 1) == 0) goto LAB_010d41a8;
  iVar6 = (int)plVar20[0x13];
  if (iVar6 < *(int *)((long)plVar20 + 0x9c)) {
    puVar11 = (undefined4 *)(plVar20[0x12] + (long)iVar6 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar6 + 1;
    *puVar11 = 0x33;
    puVar11[1] = iVar21;
    *(undefined8 *)(puVar11 + 2) = 0;
    *(undefined8 *)(puVar11 + 4) = 0;
    if (iVar13 == 0x36) goto LAB_010d3ff8;
LAB_010d3f94:
    if (iVar13 == 0x37) {
      iVar9 = (int)plVar20[0x13];
      if (*(int *)((long)plVar20 + 0x9c) <= iVar9) {
        uVar8 = 0x32;
        goto LAB_010d406c;
      }
      puVar15 = (undefined8 *)(plVar20[0x12] + (long)iVar9 * 0x18);
      uVar18 = 0x32;
      goto LAB_010d4044;
    }
    if (iVar13 != 0x39) goto LAB_010d408c;
    iVar9 = (int)plVar20[0x13];
    if (*(int *)((long)plVar20 + 0x9c) <= iVar9) {
      uVar8 = 0xb;
      iVar9 = 0;
      goto LAB_010d4080;
    }
    puVar15 = (undefined8 *)(plVar20[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar9 + 1;
    *puVar15 = 0xb;
LAB_010d404c:
    *(undefined4 *)(puVar15 + 1) = param_6;
    *(undefined4 *)((long)puVar15 + 0xc) = 0;
    puVar15[2] = 0;
  }
  else {
    iVar6 = growOp3(plVar20,0x33,iVar21,0,0);
    if (iVar13 != 0x36) goto LAB_010d3f94;
LAB_010d3ff8:
    iVar9 = (int)plVar20[0x13];
    if (iVar9 < *(int *)((long)plVar20 + 0x9c)) {
      puVar15 = (undefined8 *)(plVar20[0x12] + (long)iVar9 * 0x18);
      uVar18 = 0x33;
LAB_010d4044:
      *(int *)(plVar20 + 0x13) = iVar9 + 1;
      *(undefined4 *)puVar15 = uVar18;
      *(int *)((long)puVar15 + 4) = iVar22;
      goto LAB_010d404c;
    }
    uVar8 = 0x33;
LAB_010d406c:
    iVar9 = iVar22;
LAB_010d4080:
    growOp3(plVar20,uVar8,iVar9,param_6,0);
  }
LAB_010d408c:
  iVar9 = (int)plVar20[0x13];
  if (iVar9 < *(int *)((long)plVar20 + 0x9c)) {
    puVar15 = (undefined8 *)(plVar20[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar9 + 1;
    *puVar15 = 0xb;
    *(int *)(puVar15 + 1) = iVar7;
    *(undefined4 *)((long)puVar15 + 0xc) = 0;
    puVar15[2] = 0;
  }
  else {
    growOp3(plVar20,0xb,0,iVar2 + -1,0);
  }
  iVar9 = (int)plVar20[0x13];
  if (*(char *)(*plVar20 + 99) == '\0') {
    iVar1 = iVar9 + -1;
    if (-1 < iVar6) {
      iVar1 = iVar6;
    }
    puVar16 = (undefined1 *)(plVar20[0x12] + (long)iVar1 * 0x18);
  }
  else {
    puVar16 = &sqlite3VdbeGetOp_dummy;
  }
  iVar6 = *(int *)((long)plVar20 + 0x9c);
  *(int *)(puVar16 + 8) = iVar9;
  if (iVar9 < iVar6) {
    puVar11 = (undefined4 *)(plVar20[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar9 + 1;
    *puVar11 = 0x32;
    puVar11[1] = iVar22;
    puVar11[2] = param_6;
    puVar11[3] = 0;
    *(undefined8 *)(puVar11 + 4) = 0;
  }
  else {
    growOp3(plVar20,0x32,iVar22,param_6,0);
  }
  if (1 < iVar13 - 0x37U) {
    if (*(char *)(*plVar20 + 99) == '\0') {
      puVar16 = (undefined1 *)(plVar20[0x12] + (long)(int)plVar20[0x13] * 0x18 + -0x18);
    }
    else {
      puVar16 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar16 + 8) = iVar7;
  }
LAB_010d41a8:
  sqlite3VdbeAddOp4(plVar20,0x74,0,iVar10,0,"",0xffffffff);
  iVar7 = (int)plVar20[0x13];
  if (iVar7 < *(int *)((long)plVar20 + 0x9c)) {
    puVar11 = (undefined4 *)(plVar20[0x12] + (long)iVar7 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar7 + 1;
    *puVar11 = 0x39;
    puVar11[1] = iVar10;
    puVar11[2] = 0;
    puVar11[3] = iVar21;
    *(undefined8 *)(puVar11 + 4) = 0;
  }
  else {
    iVar7 = growOp3(plVar20,0x39,iVar10,0,iVar21);
  }
  if (param_2 == 0x39) {
    iVar10 = (int)plVar20[0x13];
    if (iVar10 < *(int *)((long)plVar20 + 0x9c)) {
      puVar16 = (undefined1 *)(plVar20[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar10 + 1;
      *puVar16 = (char)iVar13;
      *(undefined2 *)(puVar16 + 2) = 0;
      *(int *)(puVar16 + 4) = iVar22;
      *(undefined4 *)(puVar16 + 8) = param_6;
      *(int *)(puVar16 + 0xc) = iVar21;
      *(undefined8 *)(puVar16 + 0x10) = 0;
      puVar16[1] = 0;
    }
    else {
      growOp3(plVar20,iVar13,iVar22,param_6,iVar21);
    }
  }
  iVar10 = (int)plVar20[0x13];
  if (iVar10 < *(int *)((long)plVar20 + 0x9c)) {
    puVar16 = (undefined1 *)(plVar20[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar10 + 1;
    *puVar16 = uVar17;
    *(undefined2 *)(puVar16 + 2) = 0;
    *(undefined4 *)(puVar16 + 4) = param_4;
    *(int *)(puVar16 + 8) = iVar21;
    *(int *)(puVar16 + 0xc) = iVar21;
    *(undefined8 *)(puVar16 + 0x10) = 0;
    puVar16[1] = 0;
  }
  else {
    growOp3(plVar20,uVar17,param_4,iVar21,iVar21);
  }
  iVar10 = (int)plVar20[0x13];
  if (*(char *)(*plVar20 + 99) == '\0') {
    iVar6 = iVar10 + -1;
    if (-1 < iVar7) {
      iVar6 = iVar7;
    }
    puVar16 = (undefined1 *)(plVar20[0x12] + (long)iVar6 * 0x18);
  }
  else {
    puVar16 = &sqlite3VdbeGetOp_dummy;
  }
  iVar7 = *(int *)((long)plVar20 + 0x9c);
  *(int *)(puVar16 + 8) = iVar10;
  if (iVar10 < iVar7) {
    puVar16 = (undefined1 *)(plVar20[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar10 + 1;
    *puVar16 = (char)iVar13;
    *(undefined2 *)(puVar16 + 2) = 0;
    *(int *)(puVar16 + 4) = iVar22;
    *(undefined4 *)(puVar16 + 8) = param_6;
    *(int *)(puVar16 + 0xc) = iVar21;
    *(undefined8 *)(puVar16 + 0x10) = 0;
    puVar16[1] = 0;
  }
  else {
    growOp3(plVar20,iVar13,iVar22,param_6,iVar21);
  }
  lVar14 = sqlite3ExprCollSeq(plVar19,*(undefined8 *)(lVar14 + 8));
  if (lVar14 == 0) {
    lVar14 = *(long *)(*plVar19 + 0x10);
  }
  if (*(char *)(*plVar20 + 99) == '\0') {
    lVar12 = plVar20[0x12] + (long)(int)plVar20[0x13] * 0x18;
    *(undefined1 *)(lVar12 + -0x17) = 0xfe;
    *(long *)(lVar12 + -8) = lVar14;
  }
  uVar3 = *(uint *)(plVar20 + 0x13);
  if (0 < (int)uVar3) {
    *(undefined2 *)(plVar20[0x12] + (ulong)uVar3 * 0x18 + -0x16) = 0x80;
  }
  lVar14 = plVar20[3];
  if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
    resizeResolveLabel(lVar14,plVar20);
  }
  else {
    *(uint *)(*(long *)(lVar14 + 0x50) + (long)-iVar2 * 4) = uVar3;
  }
  if (iVar21 != 0) {
    bVar5 = *(byte *)((long)plVar19 + 0x1f);
    if (bVar5 < 8) {
      *(byte *)((long)plVar19 + 0x1f) = bVar5 + 1;
      *(int *)((long)plVar19 + (ulong)bVar5 * 4 + 200) = iVar21;
    }
  }
  if (iVar22 != 0) {
    bVar5 = *(byte *)((long)plVar19 + 0x1f);
    if (bVar5 < 8) {
      *(byte *)((long)plVar19 + 0x1f) = bVar5 + 1;
      *(int *)((long)plVar19 + (ulong)bVar5 * 4 + 200) = iVar22;
    }
  }
  return;
}

