
int windowCodeOp(long *param_1,int param_2,int param_3,int param_4)

{
  long lVar1;
  int iVar2;
  undefined4 uVar3;
  char cVar4;
  char cVar5;
  byte bVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  long lVar10;
  undefined8 uVar11;
  undefined4 *puVar12;
  undefined1 *puVar13;
  int *piVar14;
  int iVar15;
  undefined8 *puVar16;
  long lVar17;
  int iVar18;
  undefined4 uVar19;
  int iVar20;
  undefined4 uVar21;
  
  lVar10 = *param_1;
  lVar1 = param_1[1];
  lVar17 = param_1[2];
  cVar4 = *(char *)(lVar1 + 0x20);
  iVar2 = *(int *)(lVar10 + 0x44);
  *(int *)(lVar10 + 0x44) = iVar2 + -1;
  if ((param_2 == 2) && (*(char *)(lVar1 + 0x21) == 'Z')) {
    return 0;
  }
  if (param_3 < 1) {
LAB_010d3738:
    iVar20 = 0;
LAB_010d373c:
    if ((param_2 == 1) && (*(int *)(lVar1 + 0x84) == 0)) {
      windowAggFinal(param_1,0);
    }
  }
  else {
    iVar20 = *(int *)(lVar17 + 0x98);
    if (cVar4 != 'Y') {
      if (iVar20 < *(int *)(lVar17 + 0x9c)) {
        puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar20 * 0x18);
        *(int *)(lVar17 + 0x98) = iVar20 + 1;
        *puVar12 = 0x31;
        puVar12[1] = param_3;
        puVar12[2] = iVar2 + -1;
        puVar12[3] = 1;
        *(undefined8 *)(puVar12 + 4) = 0;
      }
      else {
        growOp3(lVar17,0x31,param_3,iVar2 + -1,1);
      }
      goto LAB_010d3738;
    }
    if (param_2 != 2) {
      windowCodeRangeTest(param_1,0x36,*(undefined4 *)((long)param_1 + 0x3c),param_3,
                          *(undefined4 *)((long)param_1 + 0x34),iVar2 + -1);
      goto LAB_010d373c;
    }
    if (*(char *)(lVar1 + 0x21) == 'V') {
      uVar21 = *(undefined4 *)((long)param_1 + 0x34);
      uVar19 = *(undefined4 *)((long)param_1 + 0x2c);
      uVar11 = 0x37;
    }
    else {
      uVar21 = *(undefined4 *)((long)param_1 + 0x2c);
      uVar19 = *(undefined4 *)((long)param_1 + 0x34);
      uVar11 = 0x39;
    }
    windowCodeRangeTest(param_1,uVar11,uVar21,param_3,uVar19,iVar2 + -1);
  }
  iVar7 = *(int *)(lVar17 + 0x98);
  if (((param_3 != 0) && (*(char *)(lVar1 + 0x21) == *(char *)(lVar1 + 0x22))) &&
     (*(char *)(lVar1 + 0x20) == 'Y')) {
    cVar5 = *(char *)(lVar10 + 0x1f);
    if (cVar5 == '\0') {
      iVar18 = *(int *)(lVar10 + 0x38) + 1;
      *(int *)(lVar10 + 0x38) = iVar18;
LAB_010d3828:
      iVar9 = *(int *)(lVar10 + 0x38) + 1;
      *(int *)(lVar10 + 0x38) = iVar9;
      if (param_2 != 2) goto LAB_010d37dc;
LAB_010d383c:
      uVar21 = *(undefined4 *)((long)param_1 + 0x2c);
      if (iVar7 < *(int *)(lVar17 + 0x9c)) {
        puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar7 * 0x18);
        *(int *)(lVar17 + 0x98) = iVar7 + 1;
        *puVar12 = 0x85;
        puVar12[1] = uVar21;
        puVar12[2] = iVar18;
        puVar12[3] = 0;
        *(undefined8 *)(puVar12 + 4) = 0;
      }
      else {
        growOp3(lVar17,0x85,uVar21,iVar18,0);
      }
      iVar15 = *(int *)(lVar17 + 0x98);
      uVar21 = *(undefined4 *)((long)param_1 + 0x3c);
      if (iVar15 < *(int *)(lVar17 + 0x9c)) {
        puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar15 * 0x18);
        *(int *)(lVar17 + 0x98) = iVar15 + 1;
        *puVar12 = 0x85;
        puVar12[1] = uVar21;
        puVar12[2] = iVar9;
        puVar12[3] = 0;
        *(undefined8 *)(puVar12 + 4) = 0;
      }
      else {
        growOp3(lVar17,0x85,uVar21,iVar9,0);
      }
      iVar15 = *(int *)(lVar17 + 0x98);
      iVar8 = iVar9;
      if (*(int *)(lVar17 + 0x9c) <= iVar15) goto LAB_010d3980;
      puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar15 * 0x18);
      *(int *)(lVar17 + 0x98) = iVar15 + 1;
      *puVar12 = 0x39;
      puVar12[1] = iVar9;
LAB_010d3960:
      *(undefined8 *)(puVar12 + 4) = 0;
      puVar12[2] = iVar2 + -1;
      puVar12[3] = iVar18;
    }
    else {
      *(byte *)(lVar10 + 0x1f) = cVar5 - 1U;
      iVar18 = *(int *)(lVar10 + (ulong)(byte)(cVar5 - 1U) * 4 + 200);
      if (cVar5 == '\x01') goto LAB_010d3828;
      *(byte *)(lVar10 + 0x1f) = cVar5 - 2U;
      iVar9 = *(int *)(lVar10 + (ulong)(byte)(cVar5 - 2U) * 4 + 200);
      if (param_2 == 2) goto LAB_010d383c;
LAB_010d37dc:
      if ((int)param_1[5] != 0) {
        uVar21 = *(undefined4 *)((long)param_1 + 0x3c);
        if (iVar7 < *(int *)(lVar17 + 0x9c)) {
          puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar7 * 0x18);
          *(int *)(lVar17 + 0x98) = iVar7 + 1;
          *puVar12 = 0x85;
          puVar12[1] = uVar21;
          puVar12[2] = iVar18;
          puVar12[3] = 0;
          *(undefined8 *)(puVar12 + 4) = 0;
        }
        else {
          growOp3(lVar17,0x85,uVar21,iVar18,0);
        }
        iVar15 = *(int *)(lVar17 + 0x98);
        iVar8 = (int)param_1[5];
        if (iVar15 < *(int *)(lVar17 + 0x9c)) {
          puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar15 * 0x18);
          *(int *)(lVar17 + 0x98) = iVar15 + 1;
          *puVar12 = 0x39;
          puVar12[1] = iVar8;
          goto LAB_010d3960;
        }
LAB_010d3980:
        growOp3(lVar17,0x39,iVar8,iVar2 + -1,iVar18);
      }
    }
    if (iVar18 != 0) {
      bVar6 = *(byte *)(lVar10 + 0x1f);
      if (bVar6 < 8) {
        *(byte *)(lVar10 + 0x1f) = bVar6 + 1;
        *(int *)(lVar10 + (ulong)bVar6 * 4 + 200) = iVar18;
      }
    }
    if (iVar9 != 0) {
      bVar6 = *(byte *)(lVar10 + 0x1f);
      if (bVar6 < 8) {
        *(byte *)(lVar10 + 0x1f) = bVar6 + 1;
        *(int *)(lVar10 + (ulong)bVar6 * 4 + 200) = iVar9;
      }
    }
  }
  if (param_2 == 2) {
    uVar21 = *(undefined4 *)((long)param_1 + 0x2c);
    uVar19 = (undefined4)param_1[6];
    iVar18 = *(int *)(lVar1 + 0x84);
    if (iVar18 != 0) {
      iVar9 = *(int *)(lVar17 + 0x98);
      iVar15 = *(int *)(lVar17 + 0x9c);
      goto LAB_010d3a10;
    }
    uVar3 = (undefined4)param_1[4];
    uVar11 = 1;
LAB_010d3a90:
    windowAggStep(param_1,lVar1,uVar21,uVar11,uVar3);
  }
  else if (param_2 == 1) {
    uVar21 = *(undefined4 *)((long)param_1 + 0x34);
    uVar19 = (undefined4)param_1[7];
    windowReturnOneRow(param_1);
  }
  else {
    uVar21 = *(undefined4 *)((long)param_1 + 0x3c);
    uVar19 = (undefined4)param_1[8];
    if (*(int *)(lVar1 + 0x84) == 0) {
      uVar3 = (undefined4)param_1[4];
      uVar11 = 0;
      goto LAB_010d3a90;
    }
    iVar9 = *(int *)(lVar17 + 0x98);
    iVar15 = *(int *)(lVar17 + 0x9c);
    iVar18 = *(int *)(lVar1 + 0x88);
LAB_010d3a10:
    if (iVar9 < iVar15) {
      puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar9 * 0x18);
      *(int *)(lVar17 + 0x98) = iVar9 + 1;
      *puVar12 = 0x54;
      puVar12[1] = iVar18;
      *(undefined8 *)(puVar12 + 2) = 1;
      *(undefined8 *)(puVar12 + 4) = 0;
    }
    else {
      growOp3(lVar17,0x54,iVar18,1,0);
    }
  }
  if (param_2 == *(int *)((long)param_1 + 0x24)) {
    iVar18 = *(int *)(lVar17 + 0x98);
    if (iVar18 < *(int *)(lVar17 + 0x9c)) {
      puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar18 * 0x18);
      *(int *)(lVar17 + 0x98) = iVar18 + 1;
      *puVar12 = 0x80;
      puVar12[1] = uVar21;
      *(undefined8 *)(puVar12 + 2) = 0;
      *(undefined8 *)(puVar12 + 4) = 0;
    }
    else {
      growOp3(lVar17,0x80,uVar21,0,0);
    }
    if (0 < (int)*(uint *)(lVar17 + 0x98)) {
      *(undefined2 *)(*(long *)(lVar17 + 0x90) + (ulong)*(uint *)(lVar17 + 0x98) * 0x18 + -0x16) = 2
      ;
    }
  }
  iVar18 = *(int *)(lVar17 + 0x98);
  if (param_4 == 0) {
    iVar9 = iVar18 + 1 + (uint)(cVar4 != 'L');
    if (iVar18 < *(int *)(lVar17 + 0x9c)) {
      *(int *)(lVar17 + 0x98) = iVar18 + 1;
      puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar18 * 0x18);
      *puVar12 = 5;
      puVar12[1] = uVar21;
      puVar12[2] = iVar9;
      puVar12[3] = 0;
      *(undefined8 *)(puVar12 + 4) = 0;
    }
    else {
      growOp3(lVar17,5,uVar21,iVar9,0);
    }
    if (cVar4 == 'L') {
      iVar9 = 0;
      goto LAB_010d3d84;
    }
    iVar18 = *(int *)(lVar17 + 0x98);
    if (*(int *)(lVar17 + 0x9c) <= iVar18) {
      growOp3(lVar17,0xb,0,iVar2 + -1,0);
      iVar9 = 0;
      piVar14 = *(int **)(lVar1 + 0x18);
      goto joined_r0x010d3cf0;
    }
    iVar9 = 0;
    puVar16 = (undefined8 *)(*(long *)(lVar17 + 0x90) + (long)iVar18 * 0x18);
    *(int *)(lVar17 + 0x98) = iVar18 + 1;
    *puVar16 = 0xb;
    *(int *)(puVar16 + 1) = iVar2 + -1;
    *(undefined4 *)((long)puVar16 + 0xc) = 0;
    puVar16[2] = 0;
    piVar14 = *(int **)(lVar1 + 0x18);
    if (piVar14 != (int *)0x0) goto LAB_010d3bec;
LAB_010d3cf4:
    iVar18 = 0;
    iVar15 = 0;
  }
  else {
    if (iVar18 < *(int *)(lVar17 + 0x9c)) {
      puVar12 = (undefined4 *)(*(long *)(lVar17 + 0x90) + (long)iVar18 * 0x18);
      *(int *)(lVar17 + 0x98) = iVar18 + 1;
      *puVar12 = 5;
      puVar12[1] = uVar21;
      puVar12[2] = iVar18 + 2;
      puVar12[3] = 0;
      *(undefined8 *)(puVar12 + 4) = 0;
    }
    else {
      growOp3(lVar17,5,uVar21,iVar18 + 2,0);
    }
    iVar9 = *(int *)(lVar17 + 0x98);
    if (iVar9 < *(int *)(lVar17 + 0x9c)) {
      puVar13 = (undefined1 *)(*(long *)(lVar17 + 0x90) + (long)iVar9 * 0x18);
      *(int *)(lVar17 + 0x98) = iVar9 + 1;
      *puVar13 = 0xb;
      *(undefined8 *)(puVar13 + 9) = 0;
      *(undefined8 *)(puVar13 + 1) = 0;
      *(undefined8 *)(puVar13 + 0x10) = 0;
    }
    else {
      iVar9 = growOp3(lVar17,0xb,0,0,0);
    }
    if (cVar4 == 'L') goto LAB_010d3d84;
    piVar14 = *(int **)(lVar1 + 0x18);
joined_r0x010d3cf0:
    if (piVar14 == (int *)0x0) goto LAB_010d3cf4;
LAB_010d3bec:
    iVar18 = *piVar14;
    if (iVar18 == 0) {
      iVar15 = 0;
    }
    else if (iVar18 == 1) {
      if (*(char *)(lVar10 + 0x1f) == '\0') {
        iVar18 = 1;
        iVar15 = *(int *)(lVar10 + 0x38) + 1;
        *(int *)(lVar10 + 0x38) = iVar15;
      }
      else {
        bVar6 = *(char *)(lVar10 + 0x1f) - 1;
        iVar18 = 1;
        *(byte *)(lVar10 + 0x1f) = bVar6;
        iVar15 = *(int *)(lVar10 + (ulong)bVar6 * 4 + 200);
      }
    }
    else if (*(int *)(lVar10 + 0x28) < iVar18) {
      iVar15 = *(int *)(lVar10 + 0x38) + 1;
      *(int *)(lVar10 + 0x38) = *(int *)(lVar10 + 0x38) + iVar18;
    }
    else {
      iVar15 = *(int *)(lVar10 + 0x2c);
      *(int *)(lVar10 + 0x28) = *(int *)(lVar10 + 0x28) - iVar18;
      *(int *)(lVar10 + 0x2c) = iVar15 + iVar18;
    }
  }
  windowReadPeerValues(param_1,uVar21,iVar15);
  windowIfNewPeer(lVar10,*(undefined8 *)(lVar1 + 0x18),iVar15,uVar19,(long)iVar7);
  if (iVar18 == 1) {
    if (iVar15 != 0) {
      bVar6 = *(byte *)(lVar10 + 0x1f);
      if (bVar6 < 8) {
        *(byte *)(lVar10 + 0x1f) = bVar6 + 1;
        *(int *)(lVar10 + (ulong)bVar6 * 4 + 200) = iVar15;
      }
    }
  }
  else if (*(int *)(lVar10 + 0x28) < iVar18) {
    *(int *)(lVar10 + 0x28) = iVar18;
    *(int *)(lVar10 + 0x2c) = iVar15;
  }
LAB_010d3d84:
  if (iVar20 != 0) {
    iVar7 = *(int *)(lVar17 + 0x98);
    if (iVar7 < *(int *)(lVar17 + 0x9c)) {
      puVar16 = (undefined8 *)(*(long *)(lVar17 + 0x90) + (long)iVar7 * 0x18);
      *(int *)(lVar17 + 0x98) = iVar7 + 1;
      *puVar16 = 0xb;
      *(int *)(puVar16 + 1) = iVar20;
      *(undefined4 *)((long)puVar16 + 0xc) = 0;
      puVar16[2] = 0;
    }
    else {
      growOp3(lVar17,0xb,0,iVar20,0);
    }
  }
  lVar10 = *(long *)(lVar17 + 0x18);
  if (*(int *)(lVar10 + 0x44) + *(int *)(lVar10 + 0x48) < 0) {
    resizeResolveLabel(lVar10,lVar17);
  }
  else {
    *(undefined4 *)(*(long *)(lVar10 + 0x50) + (long)-iVar2 * 4) = *(undefined4 *)(lVar17 + 0x98);
  }
  return iVar9;
}

