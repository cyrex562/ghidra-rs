
void pushOntoSorter(long *param_1,undefined8 *param_2,long param_3,int param_4,int param_5,
                   int param_6,int param_7)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  byte bVar5;
  ushort uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  long lVar12;
  ____u8 dest;
  undefined8 uVar13;
  int *piVar14;
  undefined1 uVar15;
  int iVar16;
  int iVar17;
  undefined4 uVar18;
  undefined4 *puVar19;
  long *plVar20;
  int iVar21;
  int iVar22;
  undefined1 *puVar23;
  
  bVar5 = *(byte *)((long)param_2 + 0x24);
  piVar14 = (int *)*param_2;
  iVar11 = *piVar14;
  iVar22 = iVar11 + (bVar5 & 1 ^ 1);
  iVar4 = *(int *)(param_2 + 1);
  iVar1 = iVar22 + param_6;
  if (param_7 == 0) {
    iVar21 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = (int)param_1[7] + iVar1;
  }
  else {
    iVar21 = param_4 - param_7;
  }
  plVar20 = (long *)param_1[2];
  if (*(int *)(param_3 + 0xc) == 0) {
    iVar17 = *(int *)(param_3 + 8);
  }
  else {
    iVar17 = *(int *)(param_3 + 0xc) + 1;
  }
  iVar10 = *(int *)((long)param_1 + 0x44) + -1;
  uVar18 = 5;
  if (param_5 == 0) {
    uVar18 = 1;
  }
  *(int *)((long)param_1 + 0x44) = iVar10;
  *(int *)((long)param_2 + 0x1c) = iVar10;
  sqlite3ExprCodeExprList(param_1,piVar14,iVar21,param_5,uVar18);
  if ((bVar5 & 1) == 0) {
    iVar10 = (int)plVar20[0x13];
    uVar18 = *(undefined4 *)((long)param_2 + 0xc);
    if (iVar10 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar10 + 1;
      *puVar19 = 0x7c;
      puVar19[1] = uVar18;
      puVar19[2] = iVar21 + iVar11;
      puVar19[3] = 0;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(plVar20,0x7c,uVar18,iVar21 + iVar11,0);
    }
  }
  if ((0 < param_6) && (param_7 == 0)) {
    lVar12 = param_1[2];
    iVar22 = iVar22 + iVar21;
    iVar10 = *(int *)(lVar12 + 0x98);
    if (iVar10 < *(int *)(lVar12 + 0x9c)) {
      puVar19 = (undefined4 *)(*(long *)(lVar12 + 0x90) + (long)iVar10 * 0x18);
      *(int *)(lVar12 + 0x98) = iVar10 + 1;
      *puVar19 = 0x4d;
      puVar19[1] = param_4;
      puVar19[2] = iVar22;
      puVar19[3] = param_6;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(lVar12,0x4d,param_4,iVar22,param_6);
    }
  }
  if (iVar4 < 1) {
    iVar22 = 0;
    goto joined_r0x010d55a4;
  }
  puVar19 = (undefined4 *)param_2[5];
  iVar10 = *(int *)(param_2 + 1);
  lVar12 = param_1[2];
  iVar22 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar22;
  if (puVar19 != (undefined4 *)0x0) {
    sqlite3ExprCodeExprList
              (param_1,*(undefined8 *)(param_3 + 0x20),*puVar19,0,*(undefined1 *)(puVar19 + 1));
  }
  iVar16 = *(int *)(lVar12 + 0x98);
  iVar9 = iVar10 + iVar21;
  iVar10 = iVar1 - iVar10;
  if (iVar16 < *(int *)(lVar12 + 0x9c)) {
    puVar19 = (undefined4 *)(*(long *)(lVar12 + 0x90) + (long)iVar16 * 0x18);
    *(int *)(lVar12 + 0x98) = iVar16 + 1;
    *puVar19 = 0x5f;
    puVar19[1] = iVar9;
    puVar19[2] = iVar10;
    puVar19[3] = iVar22;
    *(undefined8 *)(puVar19 + 4) = 0;
  }
  else {
    growOp3(lVar12,0x5f,iVar9,iVar10,iVar22);
  }
  iVar9 = *(int *)(param_2 + 1);
  iVar10 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar9 + (int)param_1[7];
  if ((bVar5 & 1) == 0) {
    iVar8 = (int)plVar20[0x13];
    if (iVar8 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar8 + 1;
      *puVar19 = 0x14;
      puVar19[1] = iVar21 + iVar11;
      *(undefined8 *)(puVar19 + 2) = 0;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      iVar16 = iVar21 + iVar11;
      uVar13 = 0x14;
LAB_010d5654:
      iVar8 = growOp3(plVar20,uVar13,iVar16,0,0);
    }
  }
  else {
    iVar8 = (int)plVar20[0x13];
    iVar16 = *(int *)((long)param_2 + 0xc);
    if (*(int *)((long)plVar20 + 0x9c) <= iVar8) {
      uVar13 = 0x76;
      goto LAB_010d5654;
    }
    puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar8 + 1;
    *puVar19 = 0x76;
    puVar19[1] = iVar16;
    *(undefined8 *)(puVar19 + 2) = 0;
    *(undefined8 *)(puVar19 + 4) = 0;
  }
  iVar16 = (int)plVar20[0x13];
  uVar18 = *(undefined4 *)(param_2 + 1);
  if (iVar16 < *(int *)((long)plVar20 + 0x9c)) {
    puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar16 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar16 + 1;
    *puVar19 = 0x58;
    puVar19[1] = iVar10;
    puVar19[2] = iVar21;
    puVar19[3] = uVar18;
    *(undefined8 *)(puVar19 + 4) = 0;
    iVar16 = *(int *)(param_2 + 3);
  }
  else {
    growOp3(plVar20,0x58,iVar10,iVar21);
    iVar16 = *(int *)(param_2 + 3);
  }
  if (iVar16 < 0) {
    iVar16 = (int)plVar20[0x13] + -1;
  }
  if (*(char *)(*plVar20 + 99) == '\0') {
    puVar23 = (undefined1 *)(plVar20[0x12] + (long)iVar16 * 0x18);
  }
  else {
    puVar23 = &sqlite3VdbeGetOp_dummy;
  }
  if (*(char *)(*param_1 + 99) != '\0') {
    return;
  }
  piVar14 = *(int **)(puVar23 + 0x10);
  dest = *(____u8 *)(piVar14 + 6);
  uVar6 = *(ushort *)((long)piVar14 + 6);
  *(int *)(puVar23 + 8) = iVar1 - iVar9;
  fastMemset(dest,0,(ulong)uVar6);
  if (*(char *)(*plVar20 + 99) == '\0') {
    lVar12 = plVar20[0x12] + (long)(int)plVar20[0x13] * 0x18;
    if (*(char *)(lVar12 + -0x17) == '\0') {
      *(int **)(lVar12 + -8) = piVar14;
      *(undefined1 *)(lVar12 + -0x17) = 0xf7;
    }
    else {
      vdbeChangeP4Full(plVar20,lVar12 + -0x18,piVar14,0xfffffff7);
    }
  }
  else if ((*(long *)(*plVar20 + 0x2f8) == 0) &&
          (iVar9 = *piVar14, *piVar14 = iVar9 + -1, iVar9 + -1 == 0)) {
    lVar12 = *(long *)(piVar14 + 4);
    if (lVar12 == 0) {
LAB_010d57cc:
      if (sqlite3Config != 0) {
        iVar9 = (*DAT_01118580)(piVar14);
        sqlite3Stat = sqlite3Stat - iVar9;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(piVar14);
    }
    else if (*(long *)(lVar12 + 0x2f8) == 0) {
      if (*(int **)(lVar12 + 0x1e8) <= piVar14) goto LAB_010d57cc;
      if (piVar14 < *(int **)(lVar12 + 0x1d8)) {
        if (piVar14 < *(int **)(lVar12 + 0x1e0)) goto LAB_010d57cc;
        uVar13 = *(undefined8 *)(lVar12 + 0x1c0);
        *(int **)(lVar12 + 0x1c0) = piVar14;
        *(undefined8 *)piVar14 = uVar13;
      }
      else {
        uVar13 = *(undefined8 *)(lVar12 + 0x1d0);
        *(int **)(lVar12 + 0x1d0) = piVar14;
        *(undefined8 *)piVar14 = uVar13;
      }
    }
    else {
      measureAllocationSize(lVar12,piVar14);
    }
  }
  uVar13 = sqlite3KeyInfoFromExprList
                     (param_1,*param_2,iVar4,
                      ~(uint)*(ushort *)((long)piVar14 + 6) + (uint)*(ushort *)(piVar14 + 2));
  *(undefined8 *)(puVar23 + 0x10) = uVar13;
  iVar16 = (int)plVar20[0x13];
  iVar9 = iVar16 + 1;
  if (iVar16 < *(int *)((long)plVar20 + 0x9c)) {
    *(int *)(plVar20 + 0x13) = iVar9;
    puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar16 * 0x18);
    *puVar19 = 0x10;
    puVar19[1] = iVar9;
    puVar19[2] = 0;
    puVar19[3] = iVar9;
    *(undefined8 *)(puVar19 + 4) = 0;
  }
  else {
    growOp3(plVar20,0x10,iVar16 + 1,0,iVar16 + 1);
  }
  iVar7 = *(int *)((long)param_1 + 0x44) + -1;
  iVar9 = (int)param_1[7] + 1;
  iVar2 = (int)plVar20[0x13];
  iVar3 = *(int *)((long)plVar20 + 0x9c);
  *(int *)((long)param_1 + 0x44) = iVar7;
  *(int *)(param_1 + 7) = iVar9;
  *(int *)(param_2 + 2) = iVar9;
  *(int *)((long)param_2 + 0x14) = iVar7;
  if (iVar2 < iVar3) {
    puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar2 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar2 + 1;
    *puVar19 = 0xc;
    puVar19[1] = iVar9;
    puVar19[2] = iVar7;
    puVar19[3] = 0;
    *(undefined8 *)(puVar19 + 4) = 0;
  }
  else {
    growOp3(plVar20,0xc,iVar9,iVar7,0);
  }
  iVar9 = (int)plVar20[0x13];
  uVar18 = *(undefined4 *)((long)param_2 + 0xc);
  if (iVar9 < *(int *)((long)plVar20 + 0x9c)) {
    puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar9 + 1;
    *puVar19 = 0x90;
    puVar19[1] = uVar18;
    *(undefined8 *)(puVar19 + 2) = 0;
    *(undefined8 *)(puVar19 + 4) = 0;
  }
  else {
    growOp3(plVar20,0x90,uVar18,0,0);
  }
  if (iVar17 != 0) {
    iVar9 = (int)plVar20[0x13];
    uVar18 = *(undefined4 *)((long)param_2 + 0x1c);
    if (iVar9 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar9 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar9 + 1;
      *puVar19 = 0x14;
      puVar19[1] = iVar17;
      puVar19[2] = uVar18;
      puVar19[3] = 0;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(plVar20,0x14,iVar17,uVar18,0);
    }
  }
  if (*(char *)(*plVar20 + 99) == '\0') {
    iVar9 = (int)plVar20[0x13] + -1;
    if (-1 < iVar8) {
      iVar9 = iVar8;
    }
    puVar23 = (undefined1 *)(plVar20[0x12] + (long)iVar9 * 0x18);
  }
  else {
    puVar23 = &sqlite3VdbeGetOp_dummy;
  }
  lVar12 = param_1[2];
  uVar18 = *(undefined4 *)(param_2 + 1);
  *(int *)(puVar23 + 8) = (int)plVar20[0x13];
  iVar9 = *(int *)(lVar12 + 0x98);
  if (iVar9 < *(int *)(lVar12 + 0x9c)) {
    puVar19 = (undefined4 *)(*(long *)(lVar12 + 0x90) + (long)iVar9 * 0x18);
    *(int *)(lVar12 + 0x98) = iVar9 + 1;
    *puVar19 = 0x4d;
    puVar19[1] = iVar21;
    puVar19[2] = iVar10;
    puVar19[3] = uVar18;
    *(undefined8 *)(puVar19 + 4) = 0;
  }
  else {
    growOp3(lVar12,0x4d,iVar21,iVar10);
  }
  if (*(char *)(*plVar20 + 99) == '\0') {
    iVar10 = (int)plVar20[0x13] + -1;
    if (-1 < iVar16) {
      iVar10 = iVar16;
    }
    puVar23 = (undefined1 *)(plVar20[0x12] + (long)iVar10 * 0x18);
  }
  else {
    puVar23 = &sqlite3VdbeGetOp_dummy;
  }
  *(int *)(puVar23 + 8) = (int)plVar20[0x13];
joined_r0x010d55a4:
  iVar10 = 0;
  if (iVar17 != 0) {
    iVar10 = (int)plVar20[0x13];
    uVar18 = *(undefined4 *)((long)param_2 + 0xc);
    if (iVar10 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar10 + 1;
      *puVar19 = 0x3b;
      puVar19[1] = iVar17;
      puVar19[2] = iVar10 + 4;
      puVar19[3] = 0;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(plVar20,0x3b,iVar17,iVar10 + 4,0);
    }
    iVar17 = (int)plVar20[0x13];
    if (iVar17 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar17 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar17 + 1;
      *puVar19 = 0x22;
      puVar19[1] = uVar18;
      *(undefined8 *)(puVar19 + 2) = 0;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(plVar20,0x22,uVar18,0,0);
    }
    iVar10 = (int)plVar20[0x13];
    if (iVar10 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar10 + 1;
      *puVar19 = 0x27;
      puVar19[1] = uVar18;
      puVar19[2] = 0;
      puVar19[3] = iVar21 + iVar4;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      iVar10 = growOp3(plVar20,0x27,uVar18,0,iVar21 + iVar4);
    }
    if (*(char *)(*plVar20 + 99) == '\0') {
      lVar12 = plVar20[0x12] + (long)iVar10 * 0x18;
      *(undefined1 *)(lVar12 + 1) = 0xfd;
      *(int *)(lVar12 + 0x10) = iVar11 - iVar4;
    }
    iVar11 = (int)plVar20[0x13];
    if (iVar11 < *(int *)((long)plVar20 + 0x9c)) {
      puVar19 = (undefined4 *)(plVar20[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar20 + 0x13) = iVar11 + 1;
      *puVar19 = 0x80;
      puVar19[1] = uVar18;
      *(undefined8 *)(puVar19 + 2) = 0;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(plVar20,0x80,uVar18,0,0);
    }
  }
  if (iVar22 == 0) {
    puVar19 = (undefined4 *)param_2[5];
    iVar11 = *(int *)(param_2 + 1);
    lVar12 = param_1[2];
    iVar22 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar22;
    if (puVar19 != (undefined4 *)0x0) {
      sqlite3ExprCodeExprList
                (param_1,*(undefined8 *)(param_3 + 0x20),*puVar19,0,*(undefined1 *)(puVar19 + 1));
    }
    iVar9 = *(int *)(lVar12 + 0x98);
    iVar17 = iVar11 + iVar21;
    iVar11 = iVar1 - iVar11;
    if (iVar9 < *(int *)(lVar12 + 0x9c)) {
      puVar19 = (undefined4 *)(*(long *)(lVar12 + 0x90) + (long)iVar9 * 0x18);
      *(int *)(lVar12 + 0x98) = iVar9 + 1;
      *puVar19 = 0x5f;
      puVar19[1] = iVar17;
      puVar19[2] = iVar11;
      puVar19[3] = iVar22;
      *(undefined8 *)(puVar19 + 4) = 0;
    }
    else {
      growOp3(lVar12,0x5f,iVar17,iVar11,iVar22);
    }
  }
  uVar18 = *(undefined4 *)((long)param_2 + 0xc);
  iVar11 = (int)plVar20[0x13];
  uVar15 = 0x88;
  if ((*(byte *)((long)param_2 + 0x24) & 1) != 0) {
    uVar15 = 0x89;
  }
  if (iVar11 < *(int *)((long)plVar20 + 0x9c)) {
    puVar23 = (undefined1 *)(plVar20[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar20 + 0x13) = iVar11 + 1;
    *puVar23 = uVar15;
    *(undefined2 *)(puVar23 + 2) = 0;
    *(undefined4 *)(puVar23 + 4) = uVar18;
    *(int *)(puVar23 + 8) = iVar22;
    *(int *)(puVar23 + 0xc) = iVar21 + iVar4;
    *(undefined8 *)(puVar23 + 0x10) = 0;
    puVar23[1] = 0;
  }
  else {
    iVar11 = growOp3(plVar20,uVar15,uVar18,iVar22);
  }
  if (*(char *)(*plVar20 + 99) == '\0') {
    lVar12 = plVar20[0x12] + (long)iVar11 * 0x18;
    *(undefined1 *)(lVar12 + 1) = 0xfd;
    *(int *)(lVar12 + 0x10) = iVar1 - iVar4;
  }
  if (iVar10 != 0) {
    iVar1 = *(int *)(param_2 + 4);
    if (iVar1 == 0) {
      iVar1 = (int)plVar20[0x13];
    }
    if (iVar10 < 0) {
      iVar10 = (int)plVar20[0x13] + -1;
    }
    if (*(char *)(*plVar20 + 99) == '\0') {
      puVar23 = (undefined1 *)(plVar20[0x12] + (long)iVar10 * 0x18);
    }
    else {
      puVar23 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar23 + 8) = iVar1;
  }
  return;
}

