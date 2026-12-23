
void sqlite3RefillIndex(long *param_1,undefined8 *param_2,uint param_3)

{
  int iVar1;
  long *plVar2;
  int iVar3;
  int iVar4;
  char cVar5;
  byte bVar6;
  ushort uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  int *piVar12;
  char *pcVar13;
  uint uVar14;
  long lVar15;
  undefined4 *puVar16;
  undefined2 uVar17;
  long lVar18;
  undefined1 *puVar19;
  long lVar20;
  code *pcVar21;
  long lVar22;
  undefined4 uVar23;
  long *plVar24;
  int iVar25;
  undefined8 *puVar26;
  ulong uVar27;
  uint local_64;
  
  lVar15 = *param_1;
  iVar3 = *(int *)((long)param_1 + 0x34);
  lVar20 = param_2[6];
  puVar26 = (undefined8 *)param_2[3];
  lVar18 = *(long *)(lVar15 + 0x20);
  *(int *)((long)param_1 + 0x34) = iVar3 + 2;
  if (lVar20 == 0) {
    uVar27 = 0xffff8000;
    pcVar21 = *(code **)(lVar15 + 0x1f0);
  }
  else {
    uVar27 = 0xffffffff;
    plVar24 = (long *)(lVar18 + 0x18);
    do {
      lVar22 = *plVar24;
      uVar27 = (ulong)((int)uVar27 + 1);
      plVar24 = plVar24 + 4;
    } while (lVar22 != lVar20);
    pcVar21 = *(code **)(lVar15 + 0x1f0);
  }
  if (((pcVar21 != (code *)0x0) && (*(char *)(lVar15 + 0xc5) == '\0')) &&
     (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar9 = (*pcVar21)(*(undefined8 *)(lVar15 + 0x1f8),0x1b,*param_2,0,
                       *(undefined8 *)
                        (lVar18 + (-(uVar27 >> 0x1f) & 0xffffffe000000000 | uVar27 << 5)),
                       param_1[0x2a]);
    if (uVar9 == 1) {
      uVar23 = 0x17;
      pcVar13 = "not authorized";
    }
    else {
      if ((uVar9 & 0xfffffffd) == 0) {
        if (uVar9 != 0) {
          return;
        }
        goto LAB_010b401c;
      }
      uVar23 = 1;
      pcVar13 = "authorizer malfunction";
    }
    sqlite3ErrorMsg(param_1,pcVar13);
    *(undefined4 *)(param_1 + 3) = uVar23;
    return;
  }
LAB_010b401c:
  iVar10 = (int)uVar27;
  if ((iVar10 != 1) &&
     (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + (long)iVar10 * 0x20 + 8) + 0x11) != '\0')) {
    lockTable(param_1,uVar27,*(undefined4 *)(puVar26 + 5),1,*puVar26);
  }
  plVar24 = (long *)param_1[2];
  if (plVar24 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar24 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar24 == (long *)0x0) {
      return;
    }
  }
  uVar9 = param_3;
  if ((int)param_3 < 0) {
    uVar9 = *(uint *)(param_2 + 0xb);
  }
  piVar12 = (int *)sqlite3KeyInfoOfIndex(param_1,param_2);
  iVar4 = *(int *)((long)param_1 + 0x34);
  uVar17 = *(undefined2 *)((long)param_2 + 0x5e);
  *(int *)((long)param_1 + 0x34) = iVar4 + 1;
  if (piVar12 != (int *)0x0) {
    *piVar12 = *piVar12 + 1;
  }
  sqlite3VdbeAddOp4(plVar24,0x75,iVar4,0,uVar17,piVar12,0xfffffff7);
  sqlite3OpenTable(param_1,iVar3,uVar27,puVar26,100);
  iVar8 = (int)plVar24[0x13];
  if (iVar8 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar8 + 1;
    *puVar16 = 0x26;
    puVar16[1] = iVar3;
    *(undefined8 *)(puVar16 + 2) = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
    cVar5 = *(char *)((long)param_1 + 0x1f);
  }
  else {
    iVar8 = growOp3(plVar24,0x26,iVar3,0,0);
    cVar5 = *(char *)((long)param_1 + 0x1f);
  }
  if (cVar5 == '\0') {
    iVar25 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar25;
  }
  else {
    *(byte *)((long)param_1 + 0x1f) = cVar5 - 1U;
    iVar25 = *(int *)((long)param_1 + (ulong)(byte)(cVar5 - 1U) * 4 + 200);
  }
  plVar2 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar2 = (long *)param_1[0x14];
  }
  *(undefined1 *)(plVar2 + 4) = 1;
  sqlite3GenerateIndexKey(param_1,param_2,iVar3,iVar25,0,&local_64,0,0);
  iVar11 = (int)plVar24[0x13];
  if (iVar11 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar11 + 1;
    *puVar16 = 0x89;
    puVar16[1] = iVar4;
    puVar16[2] = iVar25;
    puVar16[3] = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,0x89,iVar4,iVar25,0);
  }
  if (local_64 != 0) {
    lVar15 = *(long *)(param_1[2] + 0x18);
    if (*(int *)(lVar15 + 0x44) + *(int *)(lVar15 + 0x48) < 0) {
      resizeResolveLabel();
    }
    else {
      *(undefined4 *)(*(long *)(lVar15 + 0x50) + (long)(int)~local_64 * 4) =
           *(undefined4 *)(param_1[2] + 0x98);
    }
  }
  iVar11 = (int)plVar24[0x13];
  if (iVar11 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar11 + 1;
    *puVar16 = 5;
    puVar16[1] = iVar3;
    puVar16[2] = iVar8 + 1;
    puVar16[3] = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,5,iVar3,iVar8 + 1,0);
  }
  iVar11 = (int)plVar24[0x13];
  if (*(char *)(*plVar24 + 99) == '\0') {
    iVar1 = iVar11 + -1;
    if (-1 < iVar8) {
      iVar1 = iVar8;
    }
    puVar19 = (undefined1 *)(plVar24[0x12] + (long)iVar1 * 0x18);
  }
  else {
    puVar19 = &sqlite3VdbeGetOp_dummy;
  }
  *(int *)(puVar19 + 8) = iVar11;
  if ((int)param_3 < 0) {
    if (iVar11 < *(int *)((long)plVar24 + 0x9c)) {
      puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar24 + 0x13) = iVar11 + 1;
      *puVar16 = 0x8f;
      puVar16[1] = uVar9;
      puVar16[2] = iVar10;
      puVar16[3] = 0;
      *(undefined8 *)(puVar16 + 4) = 0;
    }
    else {
      growOp3(plVar24,0x8f,uVar9,uVar27,0);
    }
  }
  sqlite3VdbeAddOp4(plVar24,0x65,iVar3 + 1,uVar9,uVar27,piVar12,0xfffffff7);
  uVar9 = *(uint *)(plVar24 + 0x13);
  if (0 < (int)uVar9) {
    uVar17 = 0x11;
    if (0x7fffffff < param_3) {
      uVar17 = 1;
    }
    *(undefined2 *)(plVar24[0x12] + (ulong)uVar9 * 0x18 + -0x16) = uVar17;
  }
  if ((int)uVar9 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)(int)uVar9 * 0x18);
    *(uint *)(plVar24 + 0x13) = uVar9 + 1;
    *puVar16 = 0x24;
    puVar16[1] = iVar4;
    *(undefined8 *)(puVar16 + 2) = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
    cVar5 = *(char *)((long)param_2 + 0x62);
  }
  else {
    uVar9 = growOp3(plVar24,0x24,iVar4,0,0);
    cVar5 = *(char *)((long)param_2 + 0x62);
  }
  if (cVar5 == '\0') {
    iVar8 = (int)plVar24[0x13];
    plVar2 = param_1;
    if ((long *)param_1[0x14] != (long *)0x0) {
      plVar2 = (long *)param_1[0x14];
    }
    *(undefined1 *)((long)plVar2 + 0x21) = 1;
    iVar11 = iVar8;
  }
  else {
    iVar10 = (int)plVar24[0x13];
    if (iVar10 < *(int *)((long)plVar24 + 0x9c)) {
      puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar24 + 0x13) = iVar10 + 1;
      *puVar16 = 0xb;
      *(undefined8 *)(puVar16 + 1) = 0x100000000;
      puVar16[3] = 0;
      *(undefined8 *)(puVar16 + 4) = 0;
    }
    else {
      iVar10 = growOp3(plVar24,0xb,0,1,0);
    }
    iVar8 = (int)plVar24[0x13];
    uVar7 = *(ushort *)((long)param_2 + 0x5e);
    if (iVar8 < *(int *)((long)plVar24 + 0x9c)) {
      puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar24 + 0x13) = iVar8 + 1;
      *puVar16 = 0x82;
      puVar16[1] = iVar4;
      puVar16[2] = iVar10;
      puVar16[3] = iVar25;
      *(undefined8 *)(puVar16 + 4) = 0;
      iVar11 = iVar8;
    }
    else {
      iVar11 = growOp3(plVar24,0x82,iVar4,iVar10,iVar25);
    }
    if (*(char *)(*plVar24 + 99) == '\0') {
      lVar15 = plVar24[0x12] + (long)iVar11 * 0x18;
      *(undefined1 *)(lVar15 + 1) = 0xfd;
      *(uint *)(lVar15 + 0x10) = (uint)uVar7;
    }
    sqlite3UniqueConstraint(param_1,2,param_2);
    iVar11 = (int)plVar24[0x13];
    if (*(char *)(*plVar24 + 99) == '\0') {
      iVar1 = iVar11 + -1;
      if (-1 < iVar10) {
        iVar1 = iVar10;
      }
      puVar19 = (undefined1 *)(plVar24[0x12] + (long)iVar1 * 0x18);
    }
    else {
      puVar19 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar19 + 8) = iVar11;
  }
  if (iVar11 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar11 + 1;
    *puVar16 = 0x83;
    puVar16[1] = iVar4;
    puVar16[2] = iVar25;
    puVar16[3] = iVar3 + 1;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,0x83,iVar4,iVar25,iVar3 + 1);
  }
  iVar10 = iVar3 + 1;
  if ((*(ushort *)((long)param_2 + 99) >> 9 & 1) == 0) {
    iVar11 = (int)plVar24[0x13];
    if (iVar11 < *(int *)((long)plVar24 + 0x9c)) {
      puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar24 + 0x13) = iVar11 + 1;
      *puVar16 = 0x87;
      puVar16[1] = iVar10;
      *(undefined8 *)(puVar16 + 2) = 0;
      *(undefined8 *)(puVar16 + 4) = 0;
    }
    else {
      growOp3(plVar24,0x87,iVar3 + 1,0,0);
    }
  }
  iVar11 = (int)plVar24[0x13];
  if (iVar11 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar11 + 1;
    *puVar16 = 0x88;
    puVar16[1] = iVar10;
    puVar16[2] = iVar25;
    puVar16[3] = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,0x88,iVar3 + 1,iVar25,0);
  }
  uVar14 = *(uint *)(plVar24 + 0x13);
  if (0 < (int)uVar14) {
    *(undefined2 *)(plVar24[0x12] + (ulong)uVar14 * 0x18 + -0x16) = 0x10;
  }
  if (iVar25 != 0) {
    bVar6 = *(byte *)((long)param_1 + 0x1f);
    if (bVar6 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
      *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = iVar25;
      uVar14 = *(uint *)(plVar24 + 0x13);
    }
  }
  if ((int)uVar14 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)(int)uVar14 * 0x18);
    *(uint *)(plVar24 + 0x13) = uVar14 + 1;
    *puVar16 = 3;
    puVar16[1] = iVar4;
    puVar16[2] = iVar8;
    puVar16[3] = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,3,iVar4,iVar8,0);
  }
  iVar8 = (int)plVar24[0x13];
  if (*(char *)(*plVar24 + 99) == '\0') {
    uVar14 = iVar8 - 1;
    if (-1 < (int)uVar9) {
      uVar14 = uVar9;
    }
    puVar19 = (undefined1 *)(plVar24[0x12] + (long)(int)uVar14 * 0x18);
  }
  else {
    puVar19 = &sqlite3VdbeGetOp_dummy;
  }
  iVar25 = *(int *)((long)plVar24 + 0x9c);
  *(int *)(puVar19 + 8) = iVar8;
  if (iVar8 < iVar25) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar8 + 1;
    *puVar16 = 0x78;
    puVar16[1] = iVar3;
    *(undefined8 *)(puVar16 + 2) = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,0x78,iVar3,0,0);
  }
  iVar3 = (int)plVar24[0x13];
  if (iVar3 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar3 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar3 + 1;
    *puVar16 = 0x78;
    puVar16[1] = iVar10;
    *(undefined8 *)(puVar16 + 2) = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,0x78,iVar10,0,0);
  }
  iVar3 = (int)plVar24[0x13];
  if (iVar3 < *(int *)((long)plVar24 + 0x9c)) {
    puVar16 = (undefined4 *)(plVar24[0x12] + (long)iVar3 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar3 + 1;
    *puVar16 = 0x78;
    puVar16[1] = iVar4;
    *(undefined8 *)(puVar16 + 2) = 0;
    *(undefined8 *)(puVar16 + 4) = 0;
  }
  else {
    growOp3(plVar24,0x78,iVar4,0,0);
  }
  return;
}

