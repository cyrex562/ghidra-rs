
void windowReturnOneRow(long *param_1)

{
  int iVar1;
  long lVar2;
  undefined4 uVar3;
  int iVar4;
  char cVar5;
  byte bVar6;
  int iVar7;
  int iVar8;
  int *piVar9;
  long lVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  byte bVar13;
  char *pcVar14;
  undefined8 uVar15;
  undefined1 uVar16;
  undefined4 uVar17;
  undefined4 *puVar18;
  undefined8 *puVar19;
  undefined1 *puVar20;
  long *plVar21;
  int iVar22;
  int iVar23;
  int iVar24;
  int iVar25;
  int iVar26;
  long lVar27;
  long lVar28;
  int local_78;
  
  lVar2 = *param_1;
  lVar10 = param_1[1];
  plVar21 = (long *)param_1[2];
  if (*(int *)(lVar10 + 0x84) == 0) {
    lVar28 = lVar10;
    do {
      lVar27 = *(long *)(lVar28 + 0x50);
      pcVar14 = *(char **)(lVar27 + 0x38);
      if (pcVar14 == "nth_value" || pcVar14 == "first_value") {
        iVar23 = *(int *)(lVar2 + 0x44);
        uVar3 = *(undefined4 *)(lVar28 + 100);
        *(int *)(lVar2 + 0x44) = iVar23 + -1;
        if (*(char *)(lVar2 + 0x1f) == '\0') {
          iVar22 = *(int *)(lVar2 + 0x38) + 1;
          *(int *)(lVar2 + 0x38) = iVar22;
        }
        else {
          bVar13 = *(char *)(lVar2 + 0x1f) - 1;
          *(byte *)(lVar2 + 0x1f) = bVar13;
          iVar22 = *(int *)(lVar2 + 200 + (ulong)bVar13 * 4);
        }
        iVar26 = (int)plVar21[0x13];
        uVar17 = *(undefined4 *)(lVar28 + 0x60);
        if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
          puVar19 = (undefined8 *)(plVar21[0x12] + (long)iVar26 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar26 + 1;
          *puVar19 = 0x49;
          *(undefined4 *)(puVar19 + 1) = uVar17;
          *(undefined4 *)((long)puVar19 + 0xc) = 0;
          puVar19[2] = 0;
        }
        else {
          growOp3(plVar21,0x49,0,uVar17,0);
        }
        if (*(char **)(lVar27 + 0x38) == "nth_value") {
          iVar25 = (int)plVar21[0x13];
          uVar17 = *(undefined4 *)(lVar10 + 0x58);
          iVar26 = *(int *)(lVar28 + 0x7c) + 1;
          if (iVar25 < *(int *)((long)plVar21 + 0x9c)) {
            puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar25 * 0x18);
            *(int *)(plVar21 + 0x13) = iVar25 + 1;
            *puVar18 = 0x5c;
            puVar18[1] = uVar17;
            puVar18[2] = iVar26;
            puVar18[3] = iVar22;
            *(undefined8 *)(puVar18 + 4) = 0;
          }
          else {
            growOp3(plVar21,0x5c,uVar17,iVar26,iVar22);
          }
          windowCheckValue(lVar2,iVar22,2);
        }
        else {
          iVar26 = (int)plVar21[0x13];
          if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
            puVar19 = (undefined8 *)(plVar21[0x12] + (long)iVar26 * 0x18);
            *(int *)(plVar21 + 0x13) = iVar26 + 1;
            *puVar19 = 0x100000046;
            *(int *)(puVar19 + 1) = iVar22;
            *(undefined4 *)((long)puVar19 + 0xc) = 0;
            puVar19[2] = 0;
          }
          else {
            growOp3(plVar21,0x46,1,iVar22,0);
          }
        }
        iVar26 = (int)plVar21[0x13];
        uVar17 = *(undefined4 *)(lVar28 + 0x68);
        if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar26 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar26 + 1;
          *puVar18 = 0x6a;
          puVar18[1] = iVar22;
          puVar18[2] = uVar17;
          puVar18[3] = iVar22;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x6a,iVar22,uVar17,iVar22);
        }
        iVar25 = (int)plVar21[0x13];
        iVar26 = *(int *)(lVar28 + 0x68) + 1;
        if (iVar25 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar25 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar25 + 1;
          *puVar18 = 0x36;
          puVar18[1] = iVar26;
          puVar18[2] = iVar23 + -1;
          puVar18[3] = iVar22;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x36,iVar26,iVar23 + -1,iVar22);
        }
        iVar26 = (int)plVar21[0x13];
        if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar26 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar26 + 1;
          *puVar18 = 0x20;
          puVar18[1] = uVar3;
          puVar18[2] = 0;
          puVar18[3] = iVar22;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x20,uVar3,0,iVar22);
        }
        iVar26 = (int)plVar21[0x13];
        uVar17 = *(undefined4 *)(lVar28 + 0x7c);
        uVar12 = *(undefined4 *)(lVar28 + 0x60);
        if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar26 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar26 + 1;
          *puVar18 = 0x5c;
          puVar18[1] = uVar3;
          puVar18[2] = uVar17;
          puVar18[3] = uVar12;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x5c,uVar3);
        }
        lVar27 = plVar21[3];
        if (*(int *)(lVar27 + 0x44) + *(int *)(lVar27 + 0x48) < 0) {
          resizeResolveLabel(lVar27,plVar21);
        }
        else {
          *(int *)(*(long *)(lVar27 + 0x50) + (long)-iVar23 * 4) = (int)plVar21[0x13];
        }
        if (iVar22 != 0) {
          bVar13 = *(byte *)(lVar2 + 0x1f);
joined_r0x010d2b74:
          if (bVar13 < 8) {
            *(byte *)(lVar2 + 0x1f) = bVar13 + 1;
            *(int *)(lVar2 + 200 + (ulong)(uint)bVar13 * 4) = iVar22;
          }
        }
      }
      else {
        if ((pcVar14 != "lead") && (pcVar14 != "lag")) goto LAB_010d24e0;
        iVar23 = *(int *)(lVar2 + 0x44);
        uVar3 = *(undefined4 *)(lVar28 + 100);
        iVar26 = **(int **)(*(long *)(lVar28 + 0x70) + 0x20);
        *(int *)(lVar2 + 0x44) = iVar23 + -1;
        if (*(char *)(lVar2 + 0x1f) == '\0') {
          iVar22 = *(int *)(lVar2 + 0x38) + 1;
          *(int *)(lVar2 + 0x38) = iVar22;
        }
        else {
          bVar13 = *(char *)(lVar2 + 0x1f) - 1;
          *(byte *)(lVar2 + 0x1f) = bVar13;
          iVar22 = *(int *)(lVar2 + 200 + (ulong)bVar13 * 4);
        }
        uVar17 = *(undefined4 *)(lVar10 + 0x58);
        if (iVar26 < 3) {
          iVar4 = (int)plVar21[0x13];
          iVar25 = *(int *)(lVar28 + 0x60);
          if (iVar4 < *(int *)((long)plVar21 + 0x9c)) {
            puVar19 = (undefined8 *)(plVar21[0x12] + (long)iVar4 * 0x18);
            *(int *)(plVar21 + 0x13) = iVar4 + 1;
            *puVar19 = 0x49;
            *(int *)(puVar19 + 1) = iVar25;
            *(undefined4 *)((long)puVar19 + 0xc) = 0;
            goto LAB_010d2714;
          }
          uVar15 = 0x49;
          uVar12 = 0;
          uVar11 = 0;
LAB_010d28d4:
          growOp3(plVar21,uVar15,uVar11,iVar25,uVar12);
        }
        else {
          iVar4 = (int)plVar21[0x13];
          uVar12 = *(undefined4 *)(lVar28 + 0x60);
          iVar25 = *(int *)(lVar28 + 0x7c) + 2;
          if (*(int *)((long)plVar21 + 0x9c) <= iVar4) {
            uVar15 = 0x5c;
            uVar11 = uVar17;
            goto LAB_010d28d4;
          }
          puVar19 = (undefined8 *)(plVar21[0x12] + (long)iVar4 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar4 + 1;
          *(undefined4 *)puVar19 = 0x5c;
          *(undefined4 *)((long)puVar19 + 4) = uVar17;
          *(int *)(puVar19 + 1) = iVar25;
          *(undefined4 *)((long)puVar19 + 0xc) = uVar12;
LAB_010d2714:
          puVar19[2] = 0;
        }
        iVar25 = (int)plVar21[0x13];
        if (iVar25 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar25 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar25 + 1;
          *puVar18 = 0x85;
          puVar18[1] = uVar17;
          puVar18[2] = iVar22;
          puVar18[3] = 0;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x85,uVar17,iVar22,0);
        }
        if (iVar26 < 2) {
          iVar26 = (int)plVar21[0x13];
          uVar17 = 0xffffffff;
          if (*(undefined5 **)(lVar27 + 0x38) == &leadName) {
            uVar17 = 1;
          }
          if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
            puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar26 * 0x18);
            *(int *)(plVar21 + 0x13) = iVar26 + 1;
            *puVar18 = 0x54;
            puVar18[1] = iVar22;
            puVar18[2] = uVar17;
            puVar18[3] = 0;
            *(undefined8 *)(puVar18 + 4) = 0;
          }
          else {
            growOp3(plVar21,0x54,iVar22,uVar17,0);
          }
        }
        else {
          uVar16 = 0x6a;
          if (*(undefined5 **)(lVar27 + 0x38) != &leadName) {
            uVar16 = 0x6b;
          }
          if (*(char *)(lVar2 + 0x1f) == '\0') {
            iVar26 = *(int *)(lVar2 + 0x38) + 1;
            *(int *)(lVar2 + 0x38) = iVar26;
          }
          else {
            bVar13 = *(char *)(lVar2 + 0x1f) - 1;
            *(byte *)(lVar2 + 0x1f) = bVar13;
            iVar26 = *(int *)(lVar2 + 200 + (ulong)bVar13 * 4);
          }
          iVar4 = (int)plVar21[0x13];
          iVar25 = *(int *)(lVar28 + 0x7c) + 1;
          if (iVar4 < *(int *)((long)plVar21 + 0x9c)) {
            puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar4 * 0x18);
            *(int *)(plVar21 + 0x13) = iVar4 + 1;
            *puVar18 = 0x5c;
            puVar18[1] = uVar17;
            puVar18[2] = iVar25;
            puVar18[3] = iVar26;
            *(undefined8 *)(puVar18 + 4) = 0;
          }
          else {
            growOp3(plVar21,0x5c,uVar17,iVar25,iVar26);
          }
          iVar25 = (int)plVar21[0x13];
          if (iVar25 < *(int *)((long)plVar21 + 0x9c)) {
            puVar20 = (undefined1 *)(plVar21[0x12] + (long)iVar25 * 0x18);
            *(int *)(plVar21 + 0x13) = iVar25 + 1;
            *puVar20 = uVar16;
            *(undefined2 *)(puVar20 + 2) = 0;
            *(int *)(puVar20 + 4) = iVar26;
            *(int *)(puVar20 + 8) = iVar22;
            *(int *)(puVar20 + 0xc) = iVar22;
            *(undefined8 *)(puVar20 + 0x10) = 0;
            puVar20[1] = 0;
          }
          else {
            growOp3(plVar21,uVar16,iVar26,iVar22,iVar22);
          }
          if ((iVar26 != 0) && (bVar13 = *(byte *)(lVar2 + 0x1f), bVar13 < 8)) {
            *(byte *)(lVar2 + 0x1f) = bVar13 + 1;
            *(int *)(lVar2 + 200 + (ulong)bVar13 * 4) = iVar26;
          }
        }
        iVar26 = (int)plVar21[0x13];
        if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar26 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar26 + 1;
          *puVar18 = 0x20;
          puVar18[1] = uVar3;
          puVar18[2] = iVar23 + -1;
          puVar18[3] = iVar22;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x20,uVar3,iVar23 + -1,iVar22);
        }
        iVar26 = (int)plVar21[0x13];
        uVar17 = *(undefined4 *)(lVar28 + 0x7c);
        uVar12 = *(undefined4 *)(lVar28 + 0x60);
        if (iVar26 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar26 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar26 + 1;
          *puVar18 = 0x5c;
          puVar18[1] = uVar3;
          puVar18[2] = uVar17;
          puVar18[3] = uVar12;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x5c,uVar3);
        }
        lVar27 = plVar21[3];
        if (*(int *)(lVar27 + 0x44) + *(int *)(lVar27 + 0x48) < 0) {
          resizeResolveLabel(lVar27,plVar21);
        }
        else {
          *(int *)(*(long *)(lVar27 + 0x50) + (long)-iVar23 * 4) = (int)plVar21[0x13];
        }
        if (iVar22 != 0) {
          bVar13 = *(byte *)(lVar2 + 0x1f);
          goto joined_r0x010d2b74;
        }
      }
LAB_010d24e0:
      lVar28 = *(long *)(lVar28 + 0x40);
    } while (lVar28 != 0);
    goto LAB_010d32e4;
  }
  if (*(int **)(lVar10 + 0x18) == (int *)0x0) {
    iVar23 = 0;
  }
  else {
    iVar23 = **(int **)(lVar10 + 0x18);
  }
  iVar26 = *(int *)(lVar2 + 0x44);
  cVar5 = *(char *)(lVar2 + 0x1f);
  uVar3 = *(undefined4 *)(lVar10 + 100);
  *(int *)(lVar2 + 0x44) = iVar26 + -2;
  if (cVar5 == '\0') {
    iVar22 = *(int *)(lVar2 + 0x38) + 1;
    *(int *)(lVar2 + 0x38) = iVar22;
LAB_010d2bdc:
    bVar13 = 0;
    iVar25 = *(int *)(lVar2 + 0x38) + 1;
    *(int *)(lVar2 + 0x38) = iVar25;
    if (iVar23 == 0) goto LAB_010d2bc4;
LAB_010d2bf0:
    if (iVar23 == 1) {
      if (bVar13 == 0) {
        iVar24 = *(int *)(lVar2 + 0x38) + 1;
        *(int *)(lVar2 + 0x38) = iVar24;
      }
      else {
        bVar6 = bVar13 - 1;
        *(byte *)(lVar2 + 0x1f) = bVar6;
        iVar24 = *(int *)(lVar2 + (ulong)bVar6 * 4 + 200);
        if (bVar6 != 0) {
          *(byte *)(lVar2 + 0x1f) = bVar13 - 2;
          local_78 = *(int *)(lVar2 + (ulong)(byte)(bVar13 - 2) * 4 + 200);
          goto LAB_010d2cb4;
        }
      }
      local_78 = *(int *)(lVar2 + 0x38) + 1;
      *(int *)(lVar2 + 0x38) = local_78;
    }
    else {
      iVar4 = *(int *)(lVar2 + 0x28);
      iVar7 = iVar4 - iVar23;
      if (iVar4 < iVar23) {
        iVar24 = *(int *)(lVar2 + 0x38) + 1;
        *(int *)(lVar2 + 0x38) = *(int *)(lVar2 + 0x38) + iVar23;
        iVar8 = iVar4 - iVar23;
      }
      else {
        iVar24 = *(int *)(lVar2 + 0x2c);
        *(int *)(lVar2 + 0x28) = iVar7;
        *(int *)(lVar2 + 0x2c) = iVar24 + iVar23;
        iVar8 = iVar7 - iVar23;
        iVar4 = iVar7;
      }
      if (iVar4 < iVar23) {
        local_78 = *(int *)(lVar2 + 0x38) + 1;
        *(int *)(lVar2 + 0x38) = *(int *)(lVar2 + 0x38) + iVar23;
      }
      else {
        local_78 = *(int *)(lVar2 + 0x2c);
        *(int *)(lVar2 + 0x28) = iVar8;
        *(int *)(lVar2 + 0x2c) = local_78 + iVar23;
      }
    }
  }
  else {
    *(byte *)(lVar2 + 0x1f) = cVar5 - 1U;
    iVar22 = *(int *)(lVar2 + (ulong)(byte)(cVar5 - 1U) * 4 + 200);
    if (cVar5 == '\x01') goto LAB_010d2bdc;
    bVar13 = cVar5 - 2;
    *(byte *)(lVar2 + 0x1f) = bVar13;
    iVar25 = *(int *)(lVar2 + (ulong)bVar13 * 4 + 200);
    if (iVar23 != 0) goto LAB_010d2bf0;
LAB_010d2bc4:
    local_78 = 0;
    iVar24 = 0;
  }
LAB_010d2cb4:
  iVar4 = (int)plVar21[0x13];
  uVar17 = *(undefined4 *)(lVar10 + 0x58);
  if (iVar4 < *(int *)((long)plVar21 + 0x9c)) {
    puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar4 + 1;
    *puVar18 = 0x85;
    puVar18[1] = uVar17;
    puVar18[2] = iVar22;
    puVar18[3] = 0;
    *(undefined8 *)(puVar18 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x85,uVar17,iVar22,0);
  }
  windowReadPeerValues(param_1,*(undefined4 *)(lVar10 + 0x58),iVar24);
  lVar28 = lVar10;
  do {
    while( true ) {
      iVar4 = (int)plVar21[0x13];
      uVar17 = *(undefined4 *)(lVar28 + 0x5c);
      if (iVar4 < *(int *)((long)plVar21 + 0x9c)) break;
      growOp3(plVar21,0x49,0,uVar17,0);
      lVar28 = *(long *)(lVar28 + 0x40);
      if (lVar28 == 0) goto LAB_010d2d80;
    }
    puVar19 = (undefined8 *)(plVar21[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar4 + 1;
    *puVar19 = 0x49;
    *(undefined4 *)(puVar19 + 1) = uVar17;
    *(undefined4 *)((long)puVar19 + 0xc) = 0;
    puVar19[2] = 0;
    lVar28 = *(long *)(lVar28 + 0x40);
  } while (lVar28 != 0);
LAB_010d2d80:
  iVar4 = (int)plVar21[0x13];
  uVar17 = *(undefined4 *)(lVar10 + 0x84);
  if (iVar4 < *(int *)((long)plVar21 + 0x9c)) {
    puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar4 + 1;
    *puVar18 = 0x19;
    puVar18[1] = uVar3;
    puVar18[2] = iVar26 + -2;
    puVar18[3] = uVar17;
    *(undefined8 *)(puVar18 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x19,uVar3,iVar26 + -2);
  }
  iVar4 = (int)plVar21[0x13];
  if (iVar4 < *(int *)((long)plVar21 + 0x9c)) {
    puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar4 + 1;
    *puVar18 = 0x85;
    puVar18[1] = uVar3;
    puVar18[2] = iVar25;
    puVar18[3] = 0;
    *(undefined8 *)(puVar18 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x85,uVar3,iVar25,0);
  }
  iVar7 = (int)plVar21[0x13];
  uVar17 = *(undefined4 *)(lVar10 + 0x88);
  if (iVar7 < *(int *)((long)plVar21 + 0x9c)) {
    puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar7 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar7 + 1;
    *puVar18 = 0x36;
    puVar18[1] = uVar17;
    puVar18[2] = iVar26 + -2;
    puVar18[3] = iVar25;
    *(undefined8 *)(puVar18 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x36,uVar17,iVar26 + -2,iVar25);
  }
  cVar5 = *(char *)(lVar10 + 0x24);
  if (cVar5 != 'B') {
    if (cVar5 == 'U') {
      iVar7 = (int)plVar21[0x13];
      if (iVar7 < *(int *)((long)plVar21 + 0x9c)) {
        puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar7 * 0x18);
        *(int *)(plVar21 + 0x13) = iVar7 + 1;
        *puVar18 = 0x35;
        puVar18[1] = iVar22;
        puVar18[2] = iVar26 + -1;
        puVar18[3] = iVar25;
        *(undefined8 *)(puVar18 + 4) = 0;
      }
      else {
        growOp3(plVar21,0x35,iVar22,iVar26 + -1,iVar25);
      }
    }
    else {
      if (*(long *)(lVar10 + 0x18) == 0) {
        piVar9 = (int *)0x0;
        if (cVar5 != '^') goto LAB_010d2f58;
LAB_010d2ef4:
        iVar7 = (int)plVar21[0x13];
        if (*(int *)((long)plVar21 + 0x9c) <= iVar7) {
          iVar7 = growOp3(plVar21,0x35,iVar22,0,iVar25);
          goto joined_r0x010d3030;
        }
        puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar7 * 0x18);
        *(int *)(plVar21 + 0x13) = iVar7 + 1;
        *puVar18 = 0x35;
        puVar18[1] = iVar22;
        puVar18[2] = 0;
        puVar18[3] = iVar25;
        *(undefined8 *)(puVar18 + 4) = 0;
        if (piVar9 != (int *)0x0) goto LAB_010d2f60;
LAB_010d3034:
        iVar8 = (int)plVar21[0x13];
        if (iVar8 < *(int *)((long)plVar21 + 0x9c)) {
          puVar19 = (undefined8 *)(plVar21[0x12] + (long)iVar8 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar8 + 1;
          *puVar19 = 0xb;
          *(int *)(puVar19 + 1) = iVar26 + -1;
          *(undefined4 *)((long)puVar19 + 0xc) = 0;
          puVar19[2] = 0;
        }
        else {
          growOp3(plVar21,0xb,0,iVar26 + -1,0);
        }
      }
      else {
        piVar9 = (int *)sqlite3KeyInfoFromExprList(lVar2,*(long *)(lVar10 + 0x18),0,0);
        if (*(char *)(lVar10 + 0x24) == '^') goto LAB_010d2ef4;
LAB_010d2f58:
        iVar7 = 0;
joined_r0x010d3030:
        if (piVar9 == (int *)0x0) goto LAB_010d3034;
LAB_010d2f60:
        windowReadPeerValues(param_1,uVar3,local_78);
        iVar8 = (int)plVar21[0x13];
        if (iVar8 < *(int *)((long)plVar21 + 0x9c)) {
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar8 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar8 + 1;
          *puVar18 = 0x58;
          puVar18[1] = local_78;
          puVar18[2] = iVar24;
          puVar18[3] = iVar23;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x58,local_78,iVar24,iVar23);
        }
        if (*(char *)(*plVar21 + 99) == '\0') {
          lVar28 = plVar21[0x12] + (long)(int)plVar21[0x13] * 0x18;
          *(undefined1 *)(lVar28 + -0x17) = 0xf7;
          *(int **)(lVar28 + -8) = piVar9;
        }
        else if ((*(long *)(*plVar21 + 0x2f8) == 0) &&
                (iVar8 = *piVar9, *piVar9 = iVar8 + -1, iVar8 + -1 == 0)) {
          lVar28 = *(long *)(piVar9 + 4);
          if (lVar28 == 0) {
LAB_010d3390:
            if (sqlite3Config != 0) {
              iVar8 = (*DAT_01118580)(piVar9);
              sqlite3Stat = sqlite3Stat - iVar8;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(piVar9);
          }
          else if (*(long *)(lVar28 + 0x2f8) == 0) {
            if (*(int **)(lVar28 + 0x1e8) <= piVar9) goto LAB_010d3390;
            if (piVar9 < *(int **)(lVar28 + 0x1d8)) {
              if (piVar9 < *(int **)(lVar28 + 0x1e0)) goto LAB_010d3390;
              uVar15 = *(undefined8 *)(lVar28 + 0x1c0);
              *(int **)(lVar28 + 0x1c0) = piVar9;
              *(undefined8 *)piVar9 = uVar15;
            }
            else {
              uVar15 = *(undefined8 *)(lVar28 + 0x1d0);
              *(int **)(lVar28 + 0x1d0) = piVar9;
              *(undefined8 *)piVar9 = uVar15;
            }
          }
          else {
            measureAllocationSize();
          }
        }
        iVar1 = (int)plVar21[0x13];
        iVar8 = iVar1 + 1;
        if (iVar1 < *(int *)((long)plVar21 + 0x9c)) {
          *(int *)(plVar21 + 0x13) = iVar8;
          puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar1 * 0x18);
          *puVar18 = 0x10;
          puVar18[1] = iVar8;
          puVar18[2] = iVar26 + -1;
          puVar18[3] = iVar8;
          *(undefined8 *)(puVar18 + 4) = 0;
        }
        else {
          growOp3(plVar21,0x10,iVar8,iVar26 + -1,iVar8);
        }
      }
      if (iVar7 != 0) {
        if (*(char *)(*plVar21 + 99) == '\0') {
          iVar8 = (int)plVar21[0x13] + -1;
          if (-1 < iVar7) {
            iVar8 = iVar7;
          }
          puVar20 = (undefined1 *)(plVar21[0x12] + (long)iVar8 * 0x18);
        }
        else {
          puVar20 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar20 + 8) = (int)plVar21[0x13];
      }
    }
  }
  windowAggStep(param_1,lVar10,uVar3,0,(int)param_1[4]);
  lVar10 = plVar21[3];
  if (*(int *)(lVar10 + 0x44) + *(int *)(lVar10 + 0x48) < 0) {
    resizeResolveLabel(lVar10,plVar21);
    iVar7 = (int)plVar21[0x13];
  }
  else {
    iVar7 = (int)plVar21[0x13];
    *(int *)(*(long *)(lVar10 + 0x50) + (long)-iVar26 * 4) = iVar7;
  }
  if (iVar7 < *(int *)((long)plVar21 + 0x9c)) {
    puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar7 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar7 + 1;
    *puVar18 = 5;
    puVar18[1] = uVar3;
    puVar18[2] = iVar4;
    puVar18[3] = 0;
    *(undefined8 *)(puVar18 + 4) = 0;
  }
  else {
    growOp3(plVar21,5,uVar3,iVar4,0);
  }
  iVar26 = (int)plVar21[0x13];
  if (*(char *)(*plVar21 + 99) == '\0') {
    iVar8 = iVar26 + -1;
    iVar7 = iVar26;
    if (0 < iVar4) {
      iVar7 = iVar4;
    }
    lVar10 = plVar21[0x12];
    if (-2 < iVar4) {
      iVar8 = iVar4 + 1;
    }
    *(int *)(lVar10 + (long)iVar7 * 0x18 + -0x10) = iVar26;
    *(int *)(lVar10 + (long)iVar8 * 0x18 + 8) = iVar26;
    iVar26 = DAT_0111a8a0;
  }
  DAT_0111a8a0 = iVar26;
  if (iVar25 != 0) {
    bVar13 = *(byte *)(lVar2 + 0x1f);
    if (bVar13 < 8) {
      *(byte *)(lVar2 + 0x1f) = bVar13 + 1;
      *(int *)(lVar2 + (ulong)bVar13 * 4 + 200) = iVar25;
    }
  }
  if (iVar22 != 0) {
    bVar13 = *(byte *)(lVar2 + 0x1f);
    if (bVar13 < 8) {
      *(byte *)(lVar2 + 0x1f) = bVar13 + 1;
      *(int *)(lVar2 + (ulong)bVar13 * 4 + 200) = iVar22;
    }
  }
  if (iVar23 != 0) {
    if (iVar23 == 1) {
      if (local_78 != 0) {
        bVar13 = *(byte *)(lVar2 + 0x1f);
        if (bVar13 < 8) {
          *(byte *)(lVar2 + 0x1f) = bVar13 + 1;
          *(int *)(lVar2 + (ulong)bVar13 * 4 + 200) = local_78;
        }
      }
      if (iVar24 != 0) {
        bVar13 = *(byte *)(lVar2 + 0x1f);
        if (bVar13 < 8) {
          *(byte *)(lVar2 + 0x1f) = bVar13 + 1;
          *(int *)(lVar2 + (ulong)bVar13 * 4 + 200) = iVar24;
        }
      }
    }
    else if (*(int *)(lVar2 + 0x28) < iVar23) {
      *(int *)(lVar2 + 0x28) = iVar23;
      *(int *)(lVar2 + 0x2c) = local_78;
    }
  }
  windowAggFinal(param_1,1);
LAB_010d32e4:
  iVar23 = (int)plVar21[0x13];
  lVar2 = param_1[3];
  uVar3 = *(undefined4 *)((long)param_1 + 0x1c);
  if (iVar23 < *(int *)((long)plVar21 + 0x9c)) {
    puVar18 = (undefined4 *)(plVar21[0x12] + (long)iVar23 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar23 + 1;
    *puVar18 = 0xc;
    puVar18[1] = uVar3;
    puVar18[2] = (int)lVar2;
    puVar18[3] = 0;
    *(undefined8 *)(puVar18 + 4) = 0;
    return;
  }
  growOp3(plVar21,0xc,uVar3,(int)lVar2,0);
  return;
}

