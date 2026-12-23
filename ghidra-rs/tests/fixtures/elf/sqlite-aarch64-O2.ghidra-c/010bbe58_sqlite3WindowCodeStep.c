
void sqlite3WindowCodeStep
               (long *param_1,long param_2,undefined8 param_3,undefined4 param_4,undefined4 param_5)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  byte bVar4;
  short sVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  undefined8 uVar12;
  undefined1 uVar13;
  int *piVar14;
  char cVar15;
  undefined4 uVar16;
  undefined4 uVar17;
  int *piVar18;
  long lVar19;
  undefined4 *puVar20;
  undefined8 *puVar21;
  undefined1 *puVar22;
  char *pcVar23;
  int iVar24;
  long *plVar25;
  int iVar26;
  int iVar27;
  long lVar28;
  long lVar29;
  int iVar30;
  long lVar31;
  int local_10c;
  undefined8 local_108;
  int local_d8;
  int local_c4;
  long *local_b0;
  long lStack_a8;
  long *local_a0;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined8 local_90;
  ulong uStack_88;
  undefined8 local_80;
  long local_78;
  undefined8 local_70;
  
  lVar29 = *(long *)(param_2 + 0x70);
  plVar25 = (long *)param_1[2];
  piVar18 = *(int **)(lVar29 + 0x18);
  if (plVar25 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar25 = (long *)sqlite3VdbeCreate(param_1);
  }
  iVar9 = *(int *)((long)param_1 + 0x44);
  uVar3 = *(uint *)(lVar29 + 0x58);
  local_70 = 0;
  lVar19 = *(long *)(param_2 + 0x28);
  *(int *)((long)param_1 + 0x44) = iVar9 + -1;
  uVar17 = *(undefined4 *)(lVar19 + 0x48);
  local_90 = 0;
  sVar5 = *(short *)(*(long *)(lVar19 + 0x28) + 0x36);
  uVar1 = uVar3 + 3;
  local_80 = (ulong)uVar3 << 0x20;
  uStack_88 = (ulong)(uVar3 + 2) << 0x20;
  local_78 = (ulong)uVar1 << 0x20;
  local_b0 = param_1;
  lStack_a8 = lVar29;
  local_a0 = plVar25;
  local_98 = param_5;
  uStack_94 = param_4;
  if (*(char *)(lVar29 + 0x21) == 'Z') {
    if (*(int *)(lVar29 + 0x84) == 0) {
      lVar19 = lVar29;
      do {
        pcVar23 = *(char **)(*(long *)(lVar19 + 0x50) + 0x38);
        if (((pcVar23 == "lag" || pcVar23 == "lead") || pcVar23 == "nth_value") ||
            pcVar23 == "first_value") goto LAB_010bbff8;
        lVar19 = *(long *)(lVar19 + 0x40);
      } while (lVar19 != 0);
      if (*(char *)(lVar29 + 0x22) == 'X') {
        if ((*(char *)(lVar29 + 0x20) == 'Y') ||
           (iVar6 = windowExprGtZero(param_1,*(undefined8 *)(lVar29 + 0x30)), iVar6 == 0))
        goto LAB_010bbff8;
        uVar16 = 3;
      }
      else {
LAB_010bbff0:
        uVar16 = 1;
      }
LAB_010bbff4:
      local_90 = CONCAT44(uVar16,(undefined4)local_90);
    }
  }
  else {
    if (*(char *)(lVar29 + 0x21) != 'V') {
      uVar16 = 2;
      goto LAB_010bbff4;
    }
    if (*(char *)(lVar29 + 0x20) != 'Y') {
      iVar6 = windowExprGtZero(param_1,*(undefined8 *)(lVar29 + 0x28));
      if (iVar6 != 0) goto LAB_010bbff0;
    }
  }
LAB_010bbff8:
  cVar15 = *(char *)(lVar29 + 0x21);
  lVar19 = param_1[7];
  iVar6 = (int)lVar19 + (int)sVar5;
  *(int *)(param_1 + 7) = iVar6 + 2;
  uStack_88 = CONCAT44(uStack_88._4_4_,iVar6 + 2);
  if ((cVar15 == 'X') || (cVar15 == 'V')) {
    iVar8 = iVar6 + 3;
    iVar10 = iVar6 + 3;
    *(int *)(param_1 + 7) = iVar8;
  }
  else {
    iVar10 = 0;
    iVar8 = iVar6 + 2;
  }
  if ((*(char *)(lVar29 + 0x22) == 'X') || (*(char *)(lVar29 + 0x22) == 'V')) {
    iVar8 = iVar8 + 1;
    *(int *)(param_1 + 7) = iVar8;
    iVar24 = iVar8;
  }
  else {
    iVar24 = 0;
  }
  iVar11 = (int)lVar19 + 1;
  if (*(char *)(lVar29 + 0x20) == 'L') {
    local_108 = 0;
    local_10c = 0;
    local_c4 = 0;
    local_d8 = 0;
  }
  else {
    if (piVar18 == (int *)0x0) {
      iVar30 = 0;
    }
    else {
      iVar30 = *piVar18;
    }
    local_d8 = *(int *)(lVar29 + 0x78) + iVar11;
    if (*(int **)(lVar29 + 0x10) != (int *)0x0) {
      local_d8 = **(int **)(lVar29 + 0x10) + local_d8;
    }
    local_c4 = iVar8 + 1;
    local_10c = iVar8 + iVar30 + 1;
    iVar27 = iVar8 + iVar30 + iVar30;
    iVar8 = iVar27 + 1;
    iVar27 = iVar27 + iVar30;
    local_78 = CONCAT44(local_78._4_4_,iVar8);
    iVar7 = iVar27 + 1;
    local_80 = CONCAT44(local_80._4_4_,local_10c);
    local_108 = CONCAT44(iVar7,iVar8);
    local_70 = CONCAT44(local_70._4_4_,iVar7);
    *(int *)(param_1 + 7) = iVar27 + iVar30;
  }
  iVar8 = iVar6 + 2;
  iVar30 = (int)sVar5;
  iVar6 = iVar6 + 1;
  if (0 < sVar5) {
    iVar7 = 0;
    iVar27 = iVar11;
    iVar26 = iVar30;
    do {
      iVar2 = (int)plVar25[0x13];
      if (iVar2 < *(int *)((long)plVar25 + 0x9c)) {
        puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar2 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar2 + 1;
        *puVar20 = 0x5c;
        puVar20[1] = uVar17;
        puVar20[2] = iVar7;
        puVar20[3] = iVar27;
        *(undefined8 *)(puVar20 + 4) = 0;
      }
      else {
        growOp3(plVar25,0x5c,uVar17,iVar7,iVar27);
      }
      iVar26 = iVar26 + -1;
      iVar7 = iVar7 + 1;
      iVar27 = iVar27 + 1;
    } while (iVar26 != 0);
  }
  iVar7 = (int)plVar25[0x13];
  if (iVar7 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar7 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar7 + 1;
    *puVar20 = 0x5f;
    puVar20[1] = iVar11;
    puVar20[2] = iVar30;
    puVar20[3] = iVar6;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar25,0x5f,iVar11,iVar30,iVar6);
  }
  piVar14 = *(int **)(lVar29 + 0x10);
  if (piVar14 == (int *)0x0) {
    iVar30 = 0;
    iVar7 = 0;
  }
  else {
    iVar26 = *piVar14;
    iVar11 = *(int *)(lVar29 + 0x78) + iVar11;
    uVar12 = sqlite3KeyInfoFromExprList(param_1,piVar14,0,0);
    iVar7 = (int)plVar25[0x13];
    iVar27 = *(int *)((long)plVar25 + 0x9c);
    uVar17 = *(undefined4 *)(lVar29 + 0x6c);
    iVar30 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar30;
    if (iVar7 < iVar27) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar7 + 1;
      *puVar20 = 0x58;
      puVar20[1] = iVar11;
      puVar20[2] = uVar17;
      puVar20[3] = iVar26;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      iVar7 = growOp3(plVar25,0x58,iVar11,uVar17,iVar26);
    }
    if (*(char *)(*plVar25 + 99) == '\0') {
      lVar19 = plVar25[0x12] + (long)(int)plVar25[0x13] * 0x18;
      *(undefined1 *)(lVar19 + -0x17) = 0xf7;
      *(undefined8 *)(lVar19 + -8) = uVar12;
    }
    else if (*(long *)(*plVar25 + 0x2f8) == 0) {
      sqlite3KeyInfoUnref(uVar12);
    }
    iVar2 = (int)plVar25[0x13];
    iVar27 = iVar7 + 2;
    if (iVar2 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar2 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar2 + 1;
      *puVar20 = 0x10;
      puVar20[1] = iVar27;
      puVar20[2] = iVar7 + 4;
      puVar20[3] = iVar27;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar25,0x10,iVar27,iVar7 + 4,iVar27);
    }
    iVar7 = (int)plVar25[0x13];
    if (iVar7 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar7 + 1;
      *puVar20 = 0xc;
      puVar20[1] = iVar30;
      *(undefined8 *)(puVar20 + 2) = 0;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      iVar7 = growOp3(plVar25,0xc,iVar30,0,0);
    }
    iVar27 = (int)plVar25[0x13];
    uVar17 = *(undefined4 *)(lVar29 + 0x6c);
    if (iVar27 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar27 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar27 + 1;
      *puVar20 = 0x4e;
      puVar20[1] = iVar11;
      puVar20[2] = uVar17;
      puVar20[3] = iVar26 + -1;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar25,0x4e,iVar11);
    }
  }
  iVar11 = (int)plVar25[0x13];
  if (iVar11 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar11 + 1;
    *puVar20 = 0x7d;
    puVar20[1] = uVar3 + 1;
    puVar20[2] = iVar8;
    puVar20[3] = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar25,0x7d,uVar3 + 1,iVar8,0);
  }
  iVar11 = (int)plVar25[0x13];
  if (iVar11 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar11 + 1;
    *puVar20 = 0x7e;
    puVar20[1] = uVar3 + 1;
    puVar20[2] = iVar6;
    puVar20[3] = iVar8;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar25,0x7e,uVar3 + 1,iVar6,iVar8);
  }
  iVar6 = (int)plVar25[0x13];
  uVar17 = *(undefined4 *)(lVar29 + 0x80);
  if (iVar6 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar6 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar6 + 1;
    *puVar20 = 0x34;
    puVar20[1] = uVar17;
    puVar20[2] = 0;
    puVar20[3] = iVar8;
    *(undefined8 *)(puVar20 + 4) = 0;
    lVar19 = param_1[2];
  }
  else {
    iVar6 = growOp3(plVar25,0x34,uVar17,0,iVar8);
    lVar19 = param_1[2];
  }
  if (lVar19 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar19 = sqlite3VdbeCreate(param_1);
  }
  iVar8 = 0;
  lVar31 = lVar29;
  do {
    iVar11 = *(int *)(lVar19 + 0x98);
    lVar28 = *(long *)(lVar31 + 0x50);
    uVar17 = *(undefined4 *)(lVar31 + 0x5c);
    if (iVar11 < *(int *)(lVar19 + 0x9c)) {
      puVar21 = (undefined8 *)(*(long *)(lVar19 + 0x90) + (long)iVar11 * 0x18);
      *(int *)(lVar19 + 0x98) = iVar11 + 1;
      *puVar21 = 0x49;
      *(undefined4 *)(puVar21 + 1) = uVar17;
      *(undefined4 *)((long)puVar21 + 0xc) = 0;
      puVar21[2] = 0;
    }
    else {
      growOp3(lVar19,0x49,0,uVar17,0);
    }
    piVar14 = *(int **)(*(long *)(lVar31 + 0x70) + 0x20);
    iVar11 = 0;
    if (piVar14 != (int *)0x0) {
      iVar11 = *piVar14;
    }
    if (iVar8 <= iVar11) {
      iVar8 = iVar11;
    }
    if (*(int *)(lVar29 + 0x84) == 0) {
      if ((*(char **)(lVar28 + 0x38) == "nth_value") || (*(char **)(lVar28 + 0x38) == "first_value")
         ) {
        iVar11 = *(int *)(lVar19 + 0x98);
        uVar17 = *(undefined4 *)(lVar31 + 0x68);
        if (iVar11 < *(int *)(lVar19 + 0x9c)) {
          puVar21 = (undefined8 *)(*(long *)(lVar19 + 0x90) + (long)iVar11 * 0x18);
          *(int *)(lVar19 + 0x98) = iVar11 + 1;
          *puVar21 = 0x46;
          *(undefined4 *)(puVar21 + 1) = uVar17;
          *(undefined4 *)((long)puVar21 + 0xc) = 0;
          puVar21[2] = 0;
        }
        else {
          growOp3(lVar19,0x46,0,uVar17,0);
        }
        iVar27 = *(int *)(lVar19 + 0x98);
        iVar11 = *(int *)(lVar31 + 0x68) + 1;
        if (iVar27 < *(int *)(lVar19 + 0x9c)) {
          puVar21 = (undefined8 *)(*(long *)(lVar19 + 0x90) + (long)iVar27 * 0x18);
          *(int *)(lVar19 + 0x98) = iVar27 + 1;
          *puVar21 = 0x46;
          *(int *)(puVar21 + 1) = iVar11;
          *(undefined4 *)((long)puVar21 + 0xc) = 0;
          puVar21[2] = 0;
          bVar4 = *(byte *)(lVar28 + 5);
        }
        else {
          growOp3(lVar19,0x46,0,iVar11,0);
          bVar4 = *(byte *)(lVar28 + 5);
        }
      }
      else {
        bVar4 = *(byte *)(lVar28 + 5);
      }
      if (((bVar4 >> 4 & 1) != 0) && (iVar11 = *(int *)(lVar31 + 100), iVar11 != 0)) {
        iVar27 = *(int *)(lVar19 + 0x98);
        if (iVar27 < *(int *)(lVar19 + 0x9c)) {
          puVar20 = (undefined4 *)(*(long *)(lVar19 + 0x90) + (long)iVar27 * 0x18);
          *(int *)(lVar19 + 0x98) = iVar27 + 1;
          *puVar20 = 0x90;
          puVar20[1] = iVar11;
          *(undefined8 *)(puVar20 + 2) = 0;
          *(undefined8 *)(puVar20 + 4) = 0;
        }
        else {
          growOp3(lVar19,0x90,iVar11,0,0);
        }
        iVar27 = *(int *)(lVar19 + 0x98);
        iVar11 = *(int *)(lVar31 + 0x68) + 1;
        if (iVar27 < *(int *)(lVar19 + 0x9c)) {
          puVar21 = (undefined8 *)(*(long *)(lVar19 + 0x90) + (long)iVar27 * 0x18);
          *(int *)(lVar19 + 0x98) = iVar27 + 1;
          *puVar21 = 0x46;
          *(int *)(puVar21 + 1) = iVar11;
          *(undefined4 *)((long)puVar21 + 0xc) = 0;
          puVar21[2] = 0;
        }
        else {
          growOp3(lVar19,0x46,0,iVar11,0);
        }
      }
    }
    lVar31 = *(long *)(lVar31 + 0x40);
  } while (lVar31 != 0);
  lVar19 = param_1[7];
  *(int *)(param_1 + 7) = (int)lVar19 + iVar8;
  local_90 = CONCAT44(local_90._4_4_,(int)lVar19 + 1);
  if (iVar10 != 0) {
    if (param_1[2] != 0) {
      lVar19 = *(long *)(lVar29 + 0x28);
      iVar8 = sqlite3ExprCodeTarget(param_1,lVar19,iVar10);
      if (iVar8 != iVar10) {
        if ((lVar19 == 0) || ((*(byte *)(lVar19 + 6) >> 5 & 1) == 0)) {
          uVar13 = 0x4f;
        }
        else {
          uVar13 = 0x4e;
        }
        lVar19 = param_1[2];
        iVar11 = *(int *)(lVar19 + 0x98);
        if (iVar11 < *(int *)(lVar19 + 0x9c)) {
          puVar22 = (undefined1 *)(*(long *)(lVar19 + 0x90) + (long)iVar11 * 0x18);
          *(int *)(lVar19 + 0x98) = iVar11 + 1;
          *puVar22 = uVar13;
          *(undefined2 *)(puVar22 + 2) = 0;
          *(int *)(puVar22 + 4) = iVar8;
          *(int *)(puVar22 + 8) = iVar10;
          *(undefined4 *)(puVar22 + 0xc) = 0;
          *(undefined8 *)(puVar22 + 0x10) = 0;
          puVar22[1] = 0;
        }
        else {
          growOp3();
        }
      }
    }
    uVar17 = 3;
    if (*(char *)(lVar29 + 0x20) != 'Y') {
      uVar17 = 0;
    }
    windowCheckValue(param_1,iVar10,uVar17);
  }
  if (iVar24 != 0) {
    if (param_1[2] != 0) {
      lVar19 = *(long *)(lVar29 + 0x30);
      iVar8 = sqlite3ExprCodeTarget(param_1,lVar19,iVar24);
      if (iVar8 != iVar24) {
        if ((lVar19 == 0) || ((*(byte *)(lVar19 + 6) >> 5 & 1) == 0)) {
          uVar13 = 0x4f;
        }
        else {
          uVar13 = 0x4e;
        }
        lVar19 = param_1[2];
        iVar11 = *(int *)(lVar19 + 0x98);
        if (iVar11 < *(int *)(lVar19 + 0x9c)) {
          puVar22 = (undefined1 *)(*(long *)(lVar19 + 0x90) + (long)iVar11 * 0x18);
          *(int *)(lVar19 + 0x98) = iVar11 + 1;
          *puVar22 = uVar13;
          *(undefined2 *)(puVar22 + 2) = 0;
          *(int *)(puVar22 + 4) = iVar8;
          *(int *)(puVar22 + 8) = iVar24;
          *(undefined4 *)(puVar22 + 0xc) = 0;
          *(undefined8 *)(puVar22 + 0x10) = 0;
          puVar22[1] = 0;
        }
        else {
          growOp3();
        }
      }
    }
    uVar17 = 4;
    if (*(char *)(lVar29 + 0x20) != 'Y') {
      uVar17 = 1;
    }
    windowCheckValue(param_1,iVar24,uVar17);
  }
  if (*(char *)(lVar29 + 0x20) == 'Y') {
LAB_010bca5c:
    cVar15 = *(char *)(lVar29 + 0x21);
  }
  else {
    cVar15 = *(char *)(lVar29 + 0x21);
    if ((iVar10 != 0) && (cVar15 == *(char *)(lVar29 + 0x22))) {
      iVar8 = (int)plVar25[0x13];
      uVar13 = 0x39;
      if (cVar15 != 'V') {
        uVar13 = 0x37;
      }
      if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
        puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar8 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar8 + 1;
        *puVar22 = uVar13;
        *(undefined2 *)(puVar22 + 2) = 0;
        *(int *)(puVar22 + 4) = iVar10;
        *(undefined4 *)(puVar22 + 8) = 0;
        *(int *)(puVar22 + 0xc) = iVar24;
        *(undefined8 *)(puVar22 + 0x10) = 0;
        puVar22[1] = 0;
      }
      else {
        iVar8 = growOp3(plVar25,uVar13,iVar10,0,iVar24);
      }
      windowAggFinal(&local_b0,0);
      iVar11 = (int)plVar25[0x13];
      if (iVar11 < *(int *)((long)plVar25 + 0x9c)) {
        puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar11 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar11 + 1;
        *puVar20 = 0x26;
        puVar20[1] = uVar3;
        *(undefined8 *)(puVar20 + 2) = 1;
        *(undefined8 *)(puVar20 + 4) = 0;
      }
      else {
        growOp3(plVar25,0x26,uVar3,1,0);
      }
      windowReturnOneRow(&local_b0);
      iVar11 = (int)plVar25[0x13];
      if (iVar11 < *(int *)((long)plVar25 + 0x9c)) {
        puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar11 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar11 + 1;
        *puVar20 = 0x90;
        puVar20[1] = uVar3;
        *(undefined8 *)(puVar20 + 2) = 0;
        *(undefined8 *)(puVar20 + 4) = 0;
      }
      else {
        growOp3(plVar25,0x90,uVar3,0,0);
      }
      iVar11 = (int)plVar25[0x13];
      if (iVar11 < *(int *)((long)plVar25 + 0x9c)) {
        puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar11 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar11 + 1;
        *puVar21 = 0xb;
        *(int *)(puVar21 + 1) = iVar9 + -1;
        *(undefined4 *)((long)puVar21 + 0xc) = 0;
        puVar21[2] = 0;
      }
      else {
        growOp3(plVar25,0xb,0,iVar9 + -1,0);
      }
      if (*(char *)(*plVar25 + 99) == '\0') {
        iVar11 = (int)plVar25[0x13] + -1;
        if (-1 < iVar8) {
          iVar11 = iVar8;
        }
        puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar11 * 0x18);
      }
      else {
        puVar22 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar22 + 8) = (int)plVar25[0x13];
      goto LAB_010bca5c;
    }
  }
  if (((cVar15 == 'V') && (iVar24 != 0)) && (*(char *)(lVar29 + 0x20) != 'Y')) {
    iVar8 = (int)plVar25[0x13];
    if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar8 + 1;
      *puVar20 = 0x6b;
      puVar20[1] = iVar10;
      puVar20[2] = iVar24;
      puVar20[3] = iVar10;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar25,0x6b,iVar10,iVar24,iVar10);
    }
  }
  if (*(char *)(lVar29 + 0x21) != 'Z') {
    iVar8 = (int)plVar25[0x13];
    if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar8 + 1;
      *puVar20 = 0x26;
      puVar20[1] = uVar3 + 2;
      *(undefined8 *)(puVar20 + 2) = 1;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar25,0x26,uVar3 + 2,1,0);
    }
  }
  iVar8 = (int)plVar25[0x13];
  if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar8 + 1;
    *puVar20 = 0x26;
    puVar20[1] = uVar3;
    *(undefined8 *)(puVar20 + 2) = 1;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar25,0x26,uVar3,1,0);
  }
  iVar8 = (int)plVar25[0x13];
  if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar8 + 1;
    *puVar20 = 0x26;
    puVar20[1] = uVar1;
    *(undefined8 *)(puVar20 + 2) = 1;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar25,0x26,uVar3 + 3,1,0);
  }
  if ((local_c4 != 0) && (piVar18 != (int *)0x0)) {
    iVar8 = (int)plVar25[0x13];
    iVar11 = *piVar18;
    if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar8 + 1;
      *puVar20 = 0x4e;
      puVar20[1] = local_d8;
      puVar20[2] = local_c4;
      puVar20[3] = iVar11 + -1;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar25,0x4e,local_d8,local_c4);
    }
    iVar8 = (int)plVar25[0x13];
    iVar11 = *piVar18;
    if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar8 + 1;
      *puVar20 = 0x4e;
      puVar20[1] = local_c4;
      *(undefined8 *)(puVar20 + 4) = 0;
      puVar20[2] = local_10c;
      puVar20[3] = iVar11 + -1;
    }
    else {
      growOp3(plVar25,0x4e,local_c4,local_10c);
    }
    iVar8 = (int)plVar25[0x13];
    iVar11 = *piVar18;
    if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar8 + 1;
      *puVar20 = 0x4e;
      puVar20[1] = local_c4;
      *(undefined8 *)(puVar20 + 4) = 0;
      puVar20[2] = (undefined4)local_108;
      puVar20[3] = iVar11 + -1;
    }
    else {
      growOp3(plVar25,0x4e,local_c4,local_108 & 0xffffffff);
    }
    iVar8 = (int)plVar25[0x13];
    iVar11 = *piVar18;
    if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar8 + 1;
      *puVar20 = 0x4e;
      puVar20[1] = local_c4;
      *(undefined8 *)(puVar20 + 4) = 0;
      puVar20[2] = local_108._4_4_;
      puVar20[3] = iVar11 + -1;
    }
    else {
      growOp3(plVar25,0x4e,local_c4,local_108._4_4_);
    }
  }
  iVar8 = (int)plVar25[0x13];
  if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
    puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar8 + 1;
    *puVar21 = 0xb;
    *(int *)(puVar21 + 1) = iVar9 + -1;
    *(undefined4 *)((long)puVar21 + 0xc) = 0;
    puVar21[2] = 0;
  }
  else {
    growOp3(plVar25,0xb,0,iVar9 + -1,0);
  }
  if (*(char *)(*plVar25 + 99) == '\0') {
    iVar8 = (int)plVar25[0x13] + -1;
    if (-1 < iVar6) {
      iVar8 = iVar6;
    }
    puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar8 * 0x18);
  }
  else {
    puVar22 = &sqlite3VdbeGetOp_dummy;
  }
  *(int *)(puVar22 + 8) = (int)plVar25[0x13];
  if (local_c4 != 0) {
    windowIfNewPeer(param_1,piVar18,local_d8,local_c4,iVar9 + -1);
  }
  if (*(char *)(lVar29 + 0x21) == 'V') {
    windowCodeOp(&local_b0,3,0,0);
    if (*(char *)(lVar29 + 0x22) != 'Z') {
      if (*(char *)(lVar29 + 0x20) != 'Y') {
        iVar6 = iVar24;
        goto LAB_010bcfe8;
      }
      iVar6 = *(int *)((long)param_1 + 0x44);
      uVar17 = (undefined4)plVar25[0x13];
      *(int *)((long)param_1 + 0x44) = iVar6 + -1;
      windowCodeRangeTest(&local_b0,0x39,uVar3,iVar24,uVar1,iVar6 + -1);
      windowCodeOp(&local_b0,2,iVar10,0);
      uVar12 = 1;
      iVar8 = 0;
LAB_010bcf78:
      windowCodeOp(&local_b0,uVar12,iVar8,0);
      iVar8 = (int)plVar25[0x13];
      if (iVar8 < *(int *)((long)plVar25 + 0x9c)) {
        puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar8 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar8 + 1;
        *puVar21 = 0xb;
        *(undefined4 *)(puVar21 + 1) = uVar17;
        *(undefined4 *)((long)puVar21 + 0xc) = 0;
        puVar21[2] = 0;
      }
      else {
        growOp3(plVar25,0xb,0,uVar17,0);
      }
      lVar19 = plVar25[3];
      if (*(int *)(lVar19 + 0x44) + *(int *)(lVar19 + 0x48) < 0) {
        resizeResolveLabel(lVar19,plVar25);
      }
      else {
        *(int *)(*(long *)(lVar19 + 0x50) + (long)-iVar6 * 4) = (int)plVar25[0x13];
      }
    }
  }
  else {
    if (*(char *)(lVar29 + 0x22) == 'X') {
      if (*(char *)(lVar29 + 0x21) != 'X') {
        windowCodeOp(&local_b0,3,iVar24,0);
        goto LAB_010bcfdc;
      }
      cVar15 = *(char *)(lVar29 + 0x20);
      windowCodeOp(&local_b0,3,iVar24,0);
      if (cVar15 != 'Y') goto LAB_010bcfdc;
      windowCodeOp(&local_b0,2,iVar10,0);
      uVar12 = 1;
      iVar6 = 0;
    }
    else {
      windowCodeOp(&local_b0,3,0,0);
      if (*(char *)(lVar29 + 0x22) == 'Z') goto LAB_010bd004;
      if (*(char *)(lVar29 + 0x20) == 'Y') {
        if (iVar24 != 0) {
          iVar6 = *(int *)((long)param_1 + 0x44);
          uVar17 = (undefined4)plVar25[0x13];
          *(int *)((long)param_1 + 0x44) = iVar6 + -1;
          windowCodeRangeTest(&local_b0,0x39,uVar3,iVar24,uVar1,iVar6 + -1);
          windowCodeOp(&local_b0,1,0,0);
          uVar12 = 2;
          iVar8 = iVar10;
          goto LAB_010bcf78;
        }
      }
      else if (iVar24 != 0) {
        iVar6 = (int)plVar25[0x13];
        if (iVar6 < *(int *)((long)plVar25 + 0x9c)) {
          puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar6 * 0x18);
          *(int *)(plVar25 + 0x13) = iVar6 + 1;
          *puVar20 = 0x31;
          puVar20[1] = iVar24;
          *(undefined8 *)(puVar20 + 2) = 0x100000000;
          *(undefined8 *)(puVar20 + 4) = 0;
        }
        else {
          iVar6 = growOp3(plVar25,0x31,iVar24,0,1);
        }
        windowCodeOp(&local_b0,1,0,0);
        windowCodeOp(&local_b0,2,iVar10,0);
        if (*(char *)(*plVar25 + 99) == '\0') {
          iVar8 = (int)plVar25[0x13] + -1;
          if (-1 < iVar6) {
            iVar8 = iVar6;
          }
          puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar8 * 0x18);
        }
        else {
          puVar22 = &sqlite3VdbeGetOp_dummy;
        }
        *(int *)(puVar22 + 8) = (int)plVar25[0x13];
        goto LAB_010bd004;
      }
LAB_010bcfdc:
      iVar6 = 0;
LAB_010bcfe8:
      windowCodeOp(&local_b0,1,iVar6,0);
      uVar12 = 2;
      iVar6 = iVar10;
    }
    windowCodeOp(&local_b0,uVar12,iVar6,0);
  }
LAB_010bd004:
  lVar19 = plVar25[3];
  if (*(int *)(lVar19 + 0x44) + *(int *)(lVar19 + 0x48) < 0) {
    resizeResolveLabel(lVar19,plVar25);
  }
  else {
    *(int *)(*(long *)(lVar19 + 0x50) + (long)-iVar9 * 4) = (int)plVar25[0x13];
  }
  sqlite3WhereEnd(param_3);
  iVar9 = (int)plVar25[0x13];
  if (*(long *)(lVar29 + 0x10) == 0) {
    iVar6 = 0;
  }
  else {
    if (iVar9 < *(int *)((long)plVar25 + 0x9c)) {
      puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar9 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar9 + 1;
      *puVar21 = 0x46;
      *(int *)(puVar21 + 1) = iVar30;
      *(undefined4 *)((long)puVar21 + 0xc) = 0;
      puVar21[2] = 0;
      iVar6 = iVar9;
    }
    else {
      iVar6 = growOp3(plVar25,0x46,0,iVar30,0);
    }
    iVar9 = (int)plVar25[0x13];
    if (*(char *)(*plVar25 + 99) == '\0') {
      iVar8 = iVar9 + -1;
      if (-1 < iVar7) {
        iVar8 = iVar7;
      }
      puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar8 * 0x18);
    }
    else {
      puVar22 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar22 + 8) = iVar9;
  }
  uStack_88 = uStack_88 & 0xffffffff00000000;
  if (iVar9 < *(int *)((long)plVar25 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar9 + 1;
    *puVar20 = 0x26;
    puVar20[1] = uVar3 + 1;
    *(undefined8 *)(puVar20 + 2) = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    iVar9 = growOp3(plVar25,0x26,uVar3 + 1,0,0);
  }
  cVar15 = *(char *)(lVar29 + 0x21);
  if (*(char *)(lVar29 + 0x22) == 'X') {
    if (cVar15 == 'X') {
      cVar15 = *(char *)(lVar29 + 0x20);
      windowCodeOp(&local_b0,3,iVar24,0);
      if (cVar15 == 'Y') {
        uVar12 = 2;
        iVar24 = iVar10;
        goto LAB_010bd1e8;
      }
    }
    else {
      uVar12 = 3;
LAB_010bd1e8:
      windowCodeOp(&local_b0,uVar12,iVar24,0);
    }
    windowCodeOp(&local_b0,1,0,0);
    iVar10 = (int)plVar25[0x13];
    cVar15 = *(char *)(*plVar25 + 99);
joined_r0x010bd310:
    if (cVar15 != '\0') {
LAB_010bd214:
      puVar22 = &sqlite3VdbeGetOp_dummy;
      goto LAB_010bd32c;
    }
  }
  else {
    windowCodeOp(&local_b0,3,0,0);
    if (cVar15 != 'V') {
      lVar19 = plVar25[0x13];
      iVar8 = windowCodeOp(&local_b0,1,0,1);
      windowCodeOp(&local_b0,2,iVar10,0);
      iVar10 = (int)plVar25[0x13];
      if (iVar10 < *(int *)((long)plVar25 + 0x9c)) {
        puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar10 + 1;
        *puVar21 = 0xb;
        *(int *)(puVar21 + 1) = (int)lVar19;
        *(undefined4 *)((long)puVar21 + 0xc) = 0;
        puVar21[2] = 0;
      }
      else {
        growOp3(plVar25,0xb,0,(int)lVar19,0);
      }
      cVar15 = *(char *)(*plVar25 + 99);
      iVar10 = (int)plVar25[0x13];
      if (cVar15 == '\0') {
        iVar24 = iVar10 + -1;
        if (-1 < iVar8) {
          iVar24 = iVar8;
        }
        puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar24 * 0x18);
      }
      else {
        puVar22 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar22 + 8) = iVar10;
      goto joined_r0x010bd310;
    }
    if (*(char *)(lVar29 + 0x20) == 'Y') {
      uVar17 = (undefined4)plVar25[0x13];
      iVar10 = windowCodeOp(&local_b0,2,iVar10,1);
      iVar8 = windowCodeOp(&local_b0,1,0,1);
    }
    else {
      uVar17 = (undefined4)plVar25[0x13];
      if (*(char *)(lVar29 + 0x22) == 'Z') {
        iVar8 = windowCodeOp(&local_b0,1,iVar10,1);
        iVar10 = 0;
      }
      else {
        iVar8 = windowCodeOp(&local_b0,1,iVar24,1);
      }
      iVar10 = windowCodeOp(&local_b0,2,iVar10,1);
    }
    iVar24 = (int)plVar25[0x13];
    if (iVar24 < *(int *)((long)plVar25 + 0x9c)) {
      puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar24 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar24 + 1;
      *puVar21 = 0xb;
      *(undefined4 *)(puVar21 + 1) = uVar17;
      *(undefined4 *)((long)puVar21 + 0xc) = 0;
      puVar21[2] = 0;
    }
    else {
      growOp3(plVar25,0xb,0,uVar17,0);
    }
    iVar24 = (int)plVar25[0x13];
    puVar22 = &sqlite3VdbeGetOp_dummy;
    if (*(char *)(*plVar25 + 99) == '\0') {
      iVar11 = iVar24 + -1;
      if (-1 < iVar10) {
        iVar11 = iVar10;
      }
      puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar11 * 0x18);
    }
    *(int *)(puVar22 + 8) = iVar24;
    iVar11 = windowCodeOp(&local_b0,1,0,1);
    iVar10 = (int)plVar25[0x13];
    if (iVar10 < *(int *)((long)plVar25 + 0x9c)) {
      puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar25 + 0x13) = iVar10 + 1;
      *puVar21 = 0xb;
      *(int *)(puVar21 + 1) = iVar24;
      *(undefined4 *)((long)puVar21 + 0xc) = 0;
      puVar21[2] = 0;
    }
    else {
      growOp3(plVar25,0xb,0,iVar24,0);
    }
    iVar10 = (int)plVar25[0x13];
    if (*(char *)(*plVar25 + 99) != '\0') {
      DAT_0111a8a0 = iVar10;
      if (*(char *)(*plVar25 + 99) == '\0') goto LAB_010bd314;
      goto LAB_010bd214;
    }
    iVar24 = iVar10 + -1;
    if (-1 < iVar8) {
      iVar24 = iVar8;
    }
    lVar19 = plVar25[0x12];
    iVar8 = iVar10 + -1;
    if (-1 < iVar11) {
      iVar8 = iVar11;
    }
    *(int *)(lVar19 + (long)iVar24 * 0x18 + 8) = iVar10;
    *(int *)(lVar19 + (long)iVar8 * 0x18 + 8) = iVar10;
  }
LAB_010bd314:
  iVar8 = iVar10 + -1;
  if (-1 < iVar9) {
    iVar8 = iVar9;
  }
  puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar8 * 0x18);
LAB_010bd32c:
  iVar9 = *(int *)((long)plVar25 + 0x9c);
  *(int *)(puVar22 + 8) = iVar10;
  if (iVar10 < iVar9) {
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar10 + 1;
    *puVar20 = 0x90;
    puVar20[1] = local_80._4_4_;
    *(undefined8 *)(puVar20 + 2) = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
    lVar19 = *(long *)(lVar29 + 0x10);
  }
  else {
    growOp3(plVar25,0x90,local_80._4_4_,0,0);
    lVar19 = *(long *)(lVar29 + 0x10);
  }
  if (lVar19 != 0) {
    iVar9 = *(int *)(lVar29 + 0x84);
    if (iVar9 != 0) {
      iVar10 = (int)plVar25[0x13];
      if (iVar10 < *(int *)((long)plVar25 + 0x9c)) {
        puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar10 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar10 + 1;
        *puVar21 = 0x100000046;
        *(int *)(puVar21 + 1) = iVar9;
        *(undefined4 *)((long)puVar21 + 0xc) = 0;
        puVar21[2] = 0;
      }
      else {
        growOp3(plVar25,0x46,1,iVar9,0);
      }
      iVar9 = (int)plVar25[0x13];
      uVar17 = *(undefined4 *)(lVar29 + 0x88);
      if (iVar9 < *(int *)((long)plVar25 + 0x9c)) {
        puVar21 = (undefined8 *)(plVar25[0x12] + (long)iVar9 * 0x18);
        *(int *)(plVar25 + 0x13) = iVar9 + 1;
        *puVar21 = 0x46;
        *(undefined4 *)(puVar21 + 1) = uVar17;
        *(undefined4 *)((long)puVar21 + 0xc) = 0;
        puVar21[2] = 0;
      }
      else {
        growOp3(plVar25,0x46,0,uVar17,0);
      }
    }
    iVar9 = (int)plVar25[0x13];
    if (*(char *)(*plVar25 + 99) == '\0') {
      iVar10 = iVar9 + -1;
      if (-1 < iVar6) {
        iVar10 = iVar6;
      }
      puVar22 = (undefined1 *)(plVar25[0x12] + (long)iVar10 * 0x18);
    }
    else {
      puVar22 = &sqlite3VdbeGetOp_dummy;
    }
    iVar6 = *(int *)((long)plVar25 + 0x9c);
    *(int *)(puVar22 + 4) = iVar9;
    if (iVar6 <= iVar9) {
      growOp3(plVar25,0x42,iVar30,0,0);
      return;
    }
    puVar20 = (undefined4 *)(plVar25[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar9 + 1;
    *puVar20 = 0x42;
    puVar20[1] = iVar30;
    *(undefined8 *)(puVar20 + 2) = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  return;
}

