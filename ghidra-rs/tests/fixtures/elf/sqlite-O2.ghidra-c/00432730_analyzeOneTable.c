
void analyzeOneTable(long *param_1,undefined8 *param_2,undefined8 *param_3,undefined4 param_4,
                    int param_5,int param_6)

{
  int iVar1;
  int iVar2;
  int iVar3;
  long *plVar4;
  undefined4 *puVar5;
  undefined4 uVar6;
  long lVar7;
  bool bVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  undefined8 *puVar16;
  long *plVar17;
  long lVar18;
  undefined8 uVar19;
  long lVar20;
  undefined8 *puVar21;
  undefined1 *puVar22;
  ushort uVar23;
  long lVar24;
  int iVar25;
  char cVar26;
  int iVar27;
  int iVar28;
  ulong uVar29;
  ulong uVar30;
  int local_74;
  int local_68;
  
  lVar7 = *param_1;
  iVar27 = param_5 + 9;
  plVar17 = (long *)param_1[2];
  iVar9 = (int)param_1[7];
  if ((int)param_1[7] < iVar27) {
    iVar9 = iVar27;
  }
  *(int *)(param_1 + 7) = iVar9;
  if (plVar17 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar7 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar17 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar17 == (long *)0x0) {
      return;
    }
  }
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  if (*(char *)((long)param_2 + 0x3f) != '\0') {
    return;
  }
  uVar19 = *param_2;
  iVar9 = patternCompare(&DAT_004b732a,uVar19,&likeInfoNorm,0x5c);
  if (iVar9 == 0) {
    return;
  }
  lVar20 = param_2[0xc];
  puVar21 = *(undefined8 **)(lVar7 + 0x20);
  if (lVar20 == 0) {
    local_74 = -0x8000;
    puVar21 = puVar21 + -0x20000;
    lVar24 = -0x100000;
LAB_004332d2:
    iVar9 = sqlite3AuthCheck(param_1,0x1c,uVar19,0,*puVar21);
    if (iVar9 != 0) {
      return;
    }
  }
  else {
    if (lVar20 == puVar21[3]) {
      local_74 = 0;
      lVar24 = 0;
      goto LAB_004332d2;
    }
    lVar18 = 1;
    do {
      lVar24 = lVar18;
      puVar16 = puVar21 + 4;
      plVar4 = puVar21 + 7;
      lVar18 = lVar24 + 1;
      puVar21 = puVar16;
    } while (lVar20 != *plVar4);
    iVar9 = sqlite3AuthCheck(param_1,0x1c,uVar19,0,*puVar16);
    if (iVar9 != 0) {
      return;
    }
    local_74 = (int)lVar24;
    if (local_74 == 1) goto LAB_00432864;
    lVar24 = lVar24 << 5;
  }
  if (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + lVar24) + 0x11) != '\0') {
    lockTable(param_1,local_74,*(undefined4 *)(param_2 + 5),0,*param_2);
  }
LAB_00432864:
  iVar9 = param_5 + 4;
  iVar1 = param_5 + 6;
  iVar2 = param_5 + 8;
  iVar10 = param_6 + 2;
  if (param_6 + 2 < *(int *)((long)param_1 + 0x34)) {
    iVar10 = *(int *)((long)param_1 + 0x34);
  }
  *(int *)((long)param_1 + 0x34) = iVar10;
  sqlite3OpenTable(param_1,param_6,local_74,param_2,100);
  sqlite3VdbeLoadString(plVar17,iVar1,*param_2);
  puVar21 = (undefined8 *)param_2[2];
  if (puVar21 == (undefined8 *)0x0) {
    bVar8 = true;
  }
  else {
    iVar10 = param_5 + 1;
    bVar8 = true;
    iVar3 = param_5 + 2;
    iVar11 = param_6 + 1;
    do {
      if ((param_3 == puVar21) || (param_3 == (undefined8 *)0x0)) {
        bVar8 = (bool)(bVar8 & puVar21[9] != 0);
        if (((*(byte *)(param_2 + 6) & 0x80) == 0) || ((*(byte *)((long)puVar21 + 99) & 3) != 2)) {
          uVar23 = *(ushort *)(puVar21 + 0xc);
          uVar19 = *puVar21;
          iVar25 = uVar23 - 1;
          if ((*(byte *)((long)puVar21 + 99) & 8) != 0) {
            iVar25 = *(ushort *)((long)puVar21 + 0x5e) - 1;
          }
        }
        else {
          uVar23 = *(ushort *)((long)puVar21 + 0x5e);
          uVar19 = *param_2;
          iVar25 = uVar23 - 1;
        }
        sqlite3VdbeLoadString(plVar17,param_5 + 7,uVar19);
        uVar6 = *(undefined4 *)(puVar21 + 0xb);
        iVar14 = iVar25 + iVar27;
        if (iVar25 + iVar27 < (int)param_1[7]) {
          iVar14 = (int)param_1[7];
        }
        *(int *)(param_1 + 7) = iVar14;
        sqlite3VdbeAddOp3(plVar17,100,iVar11,uVar6,local_74);
        sqlite3VdbeSetP4KeyInfo(param_1,puVar21);
        sqlite3VdbeAddOp3(plVar17,0x46,uVar23,iVar3,0);
        sqlite3VdbeAddOp3(plVar17,0x46,*(undefined2 *)((long)puVar21 + 0x5e),param_5 + 3,0);
        iVar14 = (int)plVar17[0x13];
        if (iVar14 < *(int *)((long)plVar17 + 0x9c)) {
          *(int *)(plVar17 + 0x13) = iVar14 + 1;
          lVar24 = (long)iVar14;
          lVar20 = plVar17[0x12];
          *(int *)(lVar20 + 4 + lVar24 * 0x18) = iVar11;
          *(undefined8 *)(lVar20 + 8 + lVar24 * 0x18) = 0;
          *(undefined8 *)(lVar20 + 0x10 + lVar24 * 0x18) = 0;
          *(undefined4 *)(lVar20 + lVar24 * 0x18) = 0x26;
        }
        else {
          iVar14 = growOp3(plVar17,0x26,iVar11,0,0);
        }
        sqlite3VdbeAddOp3(plVar17,0x60,iVar11,iVar9,1);
        sqlite3VdbeAddOp3(plVar17,0x46,*(undefined4 *)(lVar7 + 0x2d8),param_5 + 5,0);
        sqlite3VdbeAddFunctionCall_isra_0(param_1,0,iVar3,iVar10,4,statInitFuncdef,0);
        sqlite3VdbeAddOp3(plVar17,0x46,0,iVar3,0);
        if (iVar25 < 1) {
          local_68 = (int)plVar17[0x13];
        }
        else {
          iVar15 = *(int *)((long)param_1 + 0x44);
          iVar12 = iVar15 + -1;
          *(int *)((long)param_1 + 0x44) = iVar12;
          lVar20 = sqlite3DbMallocRawNN(lVar7,(long)iVar25 * 4);
          if (lVar20 == 0) goto LAB_0043295b;
          iVar28 = (int)plVar17[0x13];
          if (iVar28 < *(int *)((long)plVar17 + 0x9c)) {
            local_68 = iVar28 + 1;
            *(int *)(plVar17 + 0x13) = local_68;
            lVar18 = (long)iVar28;
            lVar24 = plVar17[0x12];
            *(undefined8 *)(lVar24 + lVar18 * 0x18) = 0xb;
            *(undefined8 *)(lVar24 + 8 + lVar18 * 0x18) = 0;
            *(undefined8 *)(lVar24 + 0x10 + lVar18 * 0x18) = 0;
          }
          else {
            growOp3(plVar17,0xb,0,0,0);
            local_68 = (int)plVar17[0x13];
            iVar28 = local_68 + -1;
          }
          if (((iVar25 == 1) && (*(short *)((long)puVar21 + 0x5e) == 1)) &&
             (*(char *)((long)puVar21 + 0x62) != '\0')) {
            sqlite3VdbeAddOp3(plVar17,0x33,iVar27,iVar12,0);
          }
          uVar30 = 0;
          while( true ) {
            uVar19 = sqlite3LocateCollSeq(param_1,*(undefined8 *)(puVar21[8] + uVar30 * 8));
            sqlite3VdbeAddOp3(plVar17,0x46,uVar30 & 0xffffffff,iVar3,0);
            sqlite3VdbeAddOp3(plVar17,0x5c,iVar11,uVar30 & 0xffffffff,iVar9);
            iVar13 = (int)plVar17[0x13];
            if (iVar13 < *(int *)((long)plVar17 + 0x9c)) {
              *(int *)(plVar17 + 0x13) = iVar13 + 1;
              lVar18 = (long)iVar13;
              lVar24 = plVar17[0x12];
              *(int *)(lVar24 + 4 + lVar18 * 0x18) = iVar9;
              *(undefined4 *)(lVar24 + 8 + lVar18 * 0x18) = 0;
              *(int *)(lVar24 + 0xc + lVar18 * 0x18) = iVar27 + (int)uVar30;
              *(undefined8 *)(lVar24 + 0x10 + lVar18 * 0x18) = 0;
              *(undefined4 *)(lVar24 + lVar18 * 0x18) = 0x34;
            }
            else {
              iVar13 = growOp3(plVar17,0x34,iVar9,0);
            }
            sqlite3VdbeChangeP4(plVar17,iVar13,uVar19,0xfffffffe);
            *(int *)(lVar20 + uVar30 * 4) = iVar13;
            if (0 < (int)plVar17[0x13]) {
              *(undefined2 *)(plVar17[0x12] + ((long)(int)plVar17[0x13] * 3 + -3) * 8 + 2) = 0x80;
            }
            if ((long)iVar25 == uVar30 + 1) break;
            uVar30 = uVar30 + 1;
          }
          sqlite3VdbeAddOp3(plVar17,0x46,iVar25,iVar3,0);
          sqlite3VdbeGoto_isra_0(plVar17,iVar12);
          iVar25 = (int)plVar17[0x13];
          if (iVar28 < 0) {
            iVar28 = iVar25 + -1;
          }
          cVar26 = *(char *)(*plVar17 + 99);
          puVar22 = &dummy_68;
          if (cVar26 == '\0') {
            puVar22 = (undefined1 *)(plVar17[0x12] + (long)iVar28 * 0x18);
          }
          uVar29 = 0;
          *(int *)(puVar22 + 8) = iVar25;
          while( true ) {
            iVar12 = *(int *)(lVar20 + uVar29 * 4);
            if (iVar12 < 0) {
              iVar12 = iVar25 + -1;
            }
            puVar22 = &dummy_68;
            if (cVar26 == '\0') {
              puVar22 = (undefined1 *)(plVar17[0x12] + (long)iVar12 * 0x18);
            }
            *(int *)(puVar22 + 8) = iVar25;
            sqlite3VdbeAddOp3(plVar17,0x5c,iVar11,uVar29 & 0xffffffff,(int)uVar29 + iVar27);
            if (uVar29 == uVar30) break;
            iVar25 = (int)plVar17[0x13];
            uVar29 = uVar29 + 1;
            cVar26 = *(char *)(*plVar17 + 99);
          }
          lVar24 = plVar17[3];
          if (*(int *)(lVar24 + 0x44) + *(int *)(lVar24 + 0x48) < 0) {
            resizeResolveLabel(lVar24,plVar17);
          }
          else {
            *(int *)(*(long *)(lVar24 + 0x50) + (long)-iVar15 * 4) = (int)plVar17[0x13];
          }
          sqlite3DbFreeNN(lVar7,lVar20);
        }
        sqlite3VdbeAddFunctionCall_isra_0(param_1,1,iVar10,iVar9,2,statPushFuncdef,0);
        if (*(int *)(lVar7 + 0x2d8) == 0) {
          sqlite3VdbeAddOp3(plVar17,5,iVar11,local_68,0);
        }
        else {
          iVar25 = (int)plVar17[0x13];
          iVar12 = *(int *)((long)plVar17 + 0x9c);
          if (iVar25 < iVar12) {
            iVar15 = iVar25 + 1;
            *(int *)(plVar17 + 0x13) = iVar15;
            puVar5 = (undefined4 *)(plVar17[0x12] + (long)iVar25 * 0x18);
            *(undefined8 *)(puVar5 + 2) = 0;
            puVar5[1] = iVar9;
            *(undefined8 *)(puVar5 + 4) = 0;
            *puVar5 = 0x32;
          }
          else {
            iVar25 = growOp3(plVar17,0x32,iVar9,0,0);
            iVar15 = (int)plVar17[0x13];
            iVar12 = *(int *)((long)plVar17 + 0x9c);
          }
          if (iVar15 < iVar12) {
            *(int *)(plVar17 + 0x13) = iVar15 + 1;
            lVar24 = (long)iVar15;
            lVar20 = plVar17[0x12];
            *(int *)(lVar20 + 4 + lVar24 * 0x18) = iVar9;
            *(undefined8 *)(lVar20 + 8 + lVar24 * 0x18) = 0;
            *(undefined8 *)(lVar20 + 0x10 + lVar24 * 0x18) = 0;
            *(undefined4 *)(lVar20 + lVar24 * 0x18) = 0x12;
          }
          else {
            iVar15 = growOp3(plVar17,0x12,iVar9,0,0);
          }
          iVar12 = sqlite3VdbeAddOp4Int(plVar17,0x1a,iVar11,0,iVar27,1);
          if (iVar25 < 0) {
            iVar25 = (int)plVar17[0x13] + -1;
          }
          puVar22 = &dummy_68;
          if (*(char *)(*plVar17 + 99) == '\0') {
            puVar22 = (undefined1 *)(plVar17[0x12] + (long)iVar25 * 0x18);
          }
          *(int *)(puVar22 + 8) = (int)plVar17[0x13];
          sqlite3VdbeAddOp3(plVar17,5,iVar11,local_68,0);
          iVar25 = (int)plVar17[0x13];
          if (iVar15 < 0) {
            iVar15 = iVar25 + -1;
          }
          if (*(char *)(*plVar17 + 99) == '\0') {
            lVar20 = plVar17[0x12];
            *(int *)(lVar20 + 8 + (long)iVar15 * 0x18) = iVar25;
            iVar15 = iVar25 + -1;
            if (-1 < iVar12) {
              iVar15 = iVar12;
            }
            puVar22 = (undefined1 *)(lVar20 + (long)iVar15 * 0x18);
          }
          else {
            puVar22 = &dummy_68;
            DAT_004db508 = iVar25;
          }
          *(int *)(puVar22 + 8) = iVar25;
        }
        uVar30 = 0;
        sqlite3VdbeAddFunctionCall_isra_0(param_1,0,iVar10,iVar2,1,statGetFuncdef,0);
        sqlite3VdbeAddOp4(plVar17,0x5f,iVar1,3,iVar9,&DAT_004b7334,uVar30 & 0xffffffff00000000);
        sqlite3VdbeAddOp3(plVar17,0x7d,param_4,param_5,0);
        sqlite3VdbeAddOp3(plVar17,0x7e,param_4,iVar9,param_5);
        iVar25 = (int)plVar17[0x13];
        if (0 < iVar25) {
          *(undefined2 *)(plVar17[0x12] + ((long)iVar25 * 3 + -3) * 8 + 2) = 8;
        }
        if (iVar14 < 0) {
          iVar14 = iVar25 + -1;
        }
        puVar22 = &dummy_68;
        if (*(char *)(*plVar17 + 99) == '\0') {
          puVar22 = (undefined1 *)(plVar17[0x12] + (long)iVar14 * 0x18);
        }
        *(int *)(puVar22 + 8) = iVar25;
      }
LAB_0043295b:
      puVar21 = (undefined8 *)puVar21[5];
    } while (puVar21 != (undefined8 *)0x0);
  }
  if ((param_3 == (undefined8 *)0x0) && (bVar8)) {
    sqlite3VdbeAddOp3(plVar17,0x60,param_6,iVar2,0);
    iVar27 = (int)plVar17[0x13];
    if (iVar27 < *(int *)((long)plVar17 + 0x9c)) {
      *(int *)(plVar17 + 0x13) = iVar27 + 1;
      lVar20 = (long)iVar27;
      lVar7 = plVar17[0x12];
      *(int *)(lVar7 + 4 + lVar20 * 0x18) = iVar2;
      *(undefined8 *)(lVar7 + 8 + lVar20 * 0x18) = 0;
      *(undefined8 *)(lVar7 + 0x10 + lVar20 * 0x18) = 0;
      *(undefined4 *)(lVar7 + lVar20 * 0x18) = 0x14;
    }
    else {
      iVar27 = growOp3(plVar17,0x14,iVar2,0,0);
    }
    sqlite3VdbeAddOp3(plVar17,0x49,0,param_5 + 7,0);
    sqlite3VdbeAddOp4(plVar17,0x5f,iVar1,3,iVar9,&DAT_004b7334,0);
    sqlite3VdbeAddOp3(plVar17,0x7d,param_4,param_5,0);
    sqlite3VdbeAddOp3(plVar17,0x7e,param_4,iVar9,param_5);
    iVar9 = (int)plVar17[0x13];
    if (0 < iVar9) {
      *(undefined2 *)(plVar17[0x12] + ((long)iVar9 * 3 + -3) * 8 + 2) = 8;
    }
    if (iVar27 < 0) {
      iVar27 = iVar9 + -1;
    }
    puVar22 = &dummy_68;
    if (*(char *)(*plVar17 + 99) == '\0') {
      puVar22 = (undefined1 *)(plVar17[0x12] + (long)iVar27 * 0x18);
    }
    *(int *)(puVar22 + 8) = iVar9;
  }
  return;
}

