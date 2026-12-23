
undefined8 flattenSubquery(long *param_1,undefined1 *param_2,undefined8 param_3,int param_4)

{
  long *plVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  byte bVar5;
  bool bVar6;
  undefined4 *puVar7;
  long lVar8;
  int iVar9;
  int *piVar10;
  uint uVar11;
  ulong uVar12;
  undefined1 uVar13;
  uint *puVar14;
  uint *puVar15;
  ulong uVar16;
  ulong uVar17;
  long lVar18;
  char *pcVar19;
  ulong uVar20;
  long lVar21;
  undefined8 *puVar22;
  long lVar23;
  undefined8 uVar24;
  undefined1 *puVar25;
  char *pcVar26;
  undefined8 uVar27;
  long lVar28;
  undefined8 uVar29;
  undefined8 uVar30;
  undefined8 uVar31;
  undefined8 uVar32;
  undefined8 uVar33;
  undefined4 local_d4;
  long local_a8;
  long *local_90;
  undefined8 local_88;
  code *local_80;
  undefined8 local_78;
  undefined8 local_70;
  undefined8 uStack_68;
  
  lVar21 = *param_1;
  if (((*(byte *)(lVar21 + 0x5c) & 1) != 0) || (*(long *)(param_2 + 0x70) != 0)) {
    return 0;
  }
  piVar10 = *(int **)(param_2 + 0x28);
  iVar9 = (int)param_3;
  pcVar26 = *(char **)(piVar10 + (long)iVar9 * 0x1c + 0xc);
  if (*(long *)(pcVar26 + 0x70) != 0) {
    return 0;
  }
  lVar18 = *(long *)(pcVar26 + 0x60);
  lVar28 = param_1[0x2a];
  iVar2 = piVar10[(long)iVar9 * 0x1c + 0x12];
  if (lVar18 == 0) {
    uVar11 = *(uint *)(param_2 + 4);
  }
  else {
    if (*(long *)(param_2 + 0x60) != 0) {
      return 0;
    }
    if (*(long *)(lVar18 + 0x18) != 0) {
      return 0;
    }
    uVar11 = *(uint *)(param_2 + 4);
    if ((uVar11 >> 8 & 1) != 0) {
      return 0;
    }
  }
  iVar3 = **(int **)(pcVar26 + 0x28);
  if (iVar3 == 0) {
    return 0;
  }
  uVar4 = *(uint *)(pcVar26 + 4);
  if ((uVar4 & 1) != 0) {
    return 0;
  }
  if (lVar18 != 0) {
    if (param_4 != 0) {
      return 0;
    }
    if (1 < *piVar10) {
      return 0;
    }
  }
  puVar14 = *(uint **)(param_2 + 0x48);
  if ((puVar14 != (uint *)0x0) && (*(long *)(pcVar26 + 0x48) != 0)) {
    return 0;
  }
  if ((param_4 != 0) && (*(long *)(pcVar26 + 0x48) != 0)) {
    return 0;
  }
  if (lVar18 == 0) {
    if ((uVar4 >> 0xd & 1) != 0) {
      return 0;
    }
  }
  else {
    if (*(long *)(param_2 + 0x30) != 0) {
      return 0;
    }
    if ((uVar4 & 0x2000) != 0 || (uVar11 & 1) != 0) {
      return 0;
    }
  }
  bVar5 = *(byte *)(piVar10 + (long)iVar9 * 0x1c + 0x11);
  if ((bVar5 >> 5 & 1) == 0) {
    local_d4 = 0;
  }
  else {
    if (param_4 != 0) {
      return 0;
    }
    if (1 < iVar3) {
      return 0;
    }
    if (*(char *)(*(long *)(*(int **)(pcVar26 + 0x28) + 10) + 0x3f) == '\x01') {
      return 0;
    }
    if ((uVar11 & 1) != 0) {
      return 0;
    }
    local_d4 = 1;
  }
  if (*(long *)(pcVar26 + 0x50) != 0) {
    if (param_4 != 0) {
      return 0;
    }
    if (*(long *)(pcVar26 + 0x48) != 0) {
      return 0;
    }
    if ((bVar5 & 0x20) != 0 || (uVar11 & 1) != 0) {
      return 0;
    }
    pcVar19 = pcVar26;
    while (pcVar19 != (char *)0x0) {
      if ((pcVar19[4] & 9U) != 0) {
        return 0;
      }
      if ((*(char **)(pcVar19 + 0x50) != (char *)0x0) && (*pcVar19 != -0x7a)) {
        return 0;
      }
      if (**(int **)(pcVar19 + 0x28) < 1) {
        return 0;
      }
      plVar1 = (long *)(pcVar19 + 0x70);
      pcVar19 = *(char **)(pcVar19 + 0x50);
      if (*plVar1 != 0) {
        return 0;
      }
    }
    if (puVar14 != (uint *)0x0) {
      uVar17 = (ulong)*puVar14;
      puVar15 = puVar14 + 7;
      if (0 < (int)*puVar14) {
        do {
          if ((short)*puVar15 == 0) {
            return 0;
          }
          uVar17 = uVar17 - 1;
          puVar15 = puVar15 + 6;
        } while (uVar17 != 0);
      }
    }
    if ((uVar11 >> 0xd & 1) != 0) {
      return 0;
    }
    if (1 < *piVar10) {
      if (500 < *(int *)((long)param_1 + 0x84)) {
        return 0;
      }
      puVar7 = (undefined4 *)
               sqlite3DbMallocZero(lVar21,(long)*(int *)((long)param_1 + 0x34) * 4 + 4);
      if (puVar7 != (undefined4 *)0x0) {
        *puVar7 = *(undefined4 *)((long)param_1 + 0x34);
      }
      goto LAB_010b7050;
    }
  }
  puVar7 = (undefined4 *)0x0;
LAB_010b7050:
  param_1[0x2a] = *(long *)(piVar10 + (long)iVar9 * 0x1c + 6);
  sqlite3AuthCheck(param_1,0x15,0,0,0);
  param_1[0x2a] = lVar28;
  lVar18 = *(long *)(piVar10 + (long)iVar9 * 0x1c + 0xc);
  sqlite3DbFree(lVar21,*(undefined8 *)(piVar10 + (long)iVar9 * 0x1c + 4));
  sqlite3DbFree(lVar21,*(undefined8 *)(piVar10 + (long)iVar9 * 0x1c + 6));
  sqlite3DbFree(lVar21,*(undefined8 *)(piVar10 + (long)iVar9 * 0x1c + 8));
  (piVar10 + (long)iVar9 * 0x1c + 0xc)[0] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 0xc)[1] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 6)[0] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 6)[1] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 8)[0] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 8)[1] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 4)[0] = 0;
  (piVar10 + (long)iVar9 * 0x1c + 4)[1] = 0;
  lVar28 = *(long *)(pcVar26 + 0x50);
  if (lVar28 != 0) {
    lVar23 = *(long *)(param_2 + 0x50);
    do {
      uVar27 = *(undefined8 *)(param_2 + 0x48);
      uVar29 = *(undefined8 *)(param_2 + 0x60);
      uVar24 = *(undefined8 *)(piVar10 + (long)iVar9 * 0x1c + 10);
      (piVar10 + (long)iVar9 * 0x1c + 10)[0] = 0;
      (piVar10 + (long)iVar9 * 0x1c + 10)[1] = 0;
      *(undefined8 *)(param_2 + 0x60) = 0;
      *(undefined8 *)(param_2 + 0x48) = 0;
      *(undefined8 *)(param_2 + 0x50) = 0;
      lVar8 = sqlite3SelectDup(lVar21,param_2,0);
      *(undefined8 *)(param_2 + 0x60) = uVar29;
      *(undefined8 *)(param_2 + 0x48) = uVar27;
      *param_2 = 0x86;
      *(undefined8 *)(piVar10 + (long)iVar9 * 0x1c + 10) = uVar24;
      if (lVar8 != 0) {
        iVar3 = *(int *)((long)param_1 + 0x84) + 1;
        *(int *)((long)param_1 + 0x84) = iVar3;
        *(int *)(lVar8 + 0x10) = iVar3;
        if ((puVar7 != (undefined4 *)0x0) && (*(char *)(lVar21 + 99) == '\0')) {
          renumberCursors(param_1,lVar8,param_3,puVar7);
        }
        *(long *)(lVar8 + 0x50) = lVar23;
        if (lVar23 != 0) {
          *(long *)(lVar23 + 0x58) = lVar8;
        }
        *(undefined1 **)(lVar8 + 0x58) = param_2;
        lVar23 = lVar8;
      }
      *(long *)(param_2 + 0x50) = lVar23;
      lVar28 = *(long *)(lVar28 + 0x50);
    } while (lVar28 != 0);
  }
  sqlite3DbFree(lVar21,puVar7);
  if (*(char *)(lVar21 + 99) != '\0') {
    *(long *)(piVar10 + (long)iVar9 * 0x1c + 0xc) = lVar18;
    return 1;
  }
  lVar28 = *(long *)(piVar10 + (long)iVar9 * 0x1c + 10);
  if (lVar28 != 0) {
    iVar3 = *(int *)(lVar28 + 0x2c) + -1;
    if (iVar3 == 0) {
      plVar1 = param_1;
      if ((long *)param_1[0x14] != (long *)0x0) {
        plVar1 = (long *)param_1[0x14];
      }
      sqlite3ParserAddCleanup(plVar1,sqlite3DeleteTable);
    }
    else {
      *(int *)(lVar28 + 0x2c) = iVar3;
    }
    (piVar10 + (long)iVar9 * 0x1c + 10)[0] = 0;
    (piVar10 + (long)iVar9 * 0x1c + 10)[1] = 0;
  }
  uVar11 = 0xffffffff;
  puVar25 = param_2;
  local_a8 = lVar18;
  do {
    if (puVar25 == param_2) {
      uVar13 = (undefined1)piVar10[(long)iVar9 * 0x1c + 0x11];
    }
    else {
      uVar13 = 0;
    }
    lVar28 = *(long *)(puVar25 + 0x28);
    puVar14 = *(uint **)(local_a8 + 0x28);
    uVar4 = *puVar14;
    uVar17 = (ulong)uVar4;
    if ((int)uVar4 < 2) {
      if (uVar4 == 1) goto LAB_010b7274;
      bVar6 = false;
    }
    else {
      lVar28 = sqlite3SrcListEnlarge(param_1,lVar28,uVar4 - 1,iVar9 + 1);
      if (lVar28 == 0) break;
      *(long *)(puVar25 + 0x28) = lVar28;
LAB_010b7274:
      puVar22 = (undefined8 *)(lVar28 + (long)iVar9 * 0x70 + 0x58);
      puVar14 = puVar14 + 0x12;
      uVar12 = uVar17;
      do {
        sqlite3IdListDelete(lVar21,*puVar22);
        uVar29 = *(undefined8 *)(puVar14 + -0xc);
        uVar27 = *(undefined8 *)(puVar14 + -6);
        uVar24 = *(undefined8 *)(puVar14 + -8);
        uVar12 = uVar12 - 1;
        uVar31 = *(undefined8 *)(puVar14 + -0xe);
        uVar30 = *(undefined8 *)(puVar14 + -0x10);
        puVar22[-7] = *(undefined8 *)(puVar14 + -10);
        puVar22[-8] = uVar29;
        puVar22[-5] = uVar27;
        puVar22[-6] = uVar24;
        puVar22[-9] = uVar31;
        puVar22[-10] = uVar30;
        uVar29 = *(undefined8 *)(puVar14 + 4);
        uVar27 = *(undefined8 *)(puVar14 + 10);
        uVar24 = *(undefined8 *)(puVar14 + 8);
        uVar31 = *(undefined8 *)(puVar14 + -2);
        uVar30 = *(undefined8 *)(puVar14 + -4);
        uVar33 = *(undefined8 *)(puVar14 + 2);
        uVar32 = *(undefined8 *)puVar14;
        puVar22[1] = *(undefined8 *)(puVar14 + 6);
        *puVar22 = uVar29;
        puVar22[3] = uVar27;
        puVar22[2] = uVar24;
        puVar22[-3] = uVar31;
        puVar22[-4] = uVar30;
        puVar22[-1] = uVar33;
        puVar22[-2] = uVar32;
        puVar22 = puVar22 + 0xe;
        uVar11 = *puVar14;
        puVar14[-0xe] = 0;
        puVar14[-0xd] = 0;
        puVar14[-0x10] = 0;
        puVar14[-0xf] = 0;
        puVar14[-10] = 0;
        puVar14[-9] = 0;
        puVar14[-0xc] = 0;
        puVar14[-0xb] = 0;
        puVar14[-6] = 0;
        puVar14[-5] = 0;
        puVar14[-8] = 0;
        puVar14[-7] = 0;
        puVar14[-2] = 0;
        puVar14[-1] = 0;
        puVar14[-4] = 0;
        puVar14[-3] = 0;
        puVar14[6] = 0;
        puVar14[7] = 0;
        puVar14[4] = 0;
        puVar14[5] = 0;
        puVar14[10] = 0;
        puVar14[0xb] = 0;
        puVar14[8] = 0;
        puVar14[9] = 0;
        puVar14[2] = 0;
        puVar14[3] = 0;
        puVar14[0] = 0;
        puVar14[1] = 0;
        puVar14 = puVar14 + 0x1c;
      } while (uVar12 != 0);
      bVar6 = true;
    }
    *(undefined1 *)(lVar28 + 8 + (long)iVar9 * 0x70 + 0x3c) = uVar13;
    puVar14 = *(uint **)(local_a8 + 0x48);
    if ((puVar14 != (uint *)0x0) && (((byte)puVar25[6] >> 6 & 1) == 0)) {
      uVar4 = *puVar14;
      uVar12 = (ulong)uVar4;
      if (0 < (int)uVar4) {
        if (uVar4 == 1) {
          uVar16 = 0;
        }
        else {
          uVar16 = uVar12 & 0x7ffffffe;
          uVar20 = uVar12 & 0x7ffffffe;
          puVar15 = puVar14 + 0xd;
          do {
            uVar20 = uVar20 - 2;
            *(undefined2 *)(puVar15 + -6) = 0;
            *(undefined2 *)puVar15 = 0;
            puVar15 = puVar15 + 0xc;
          } while (uVar20 != 0);
          if (uVar16 == uVar12) goto LAB_010b7370;
        }
        puVar15 = puVar14 + uVar16 * 6 + 7;
        do {
          uVar16 = uVar16 + 1;
          *(undefined2 *)puVar15 = 0;
          puVar15 = puVar15 + 6;
        } while (uVar16 < uVar12);
      }
LAB_010b7370:
      *(uint **)(puVar25 + 0x48) = puVar14;
      *(undefined8 *)(local_a8 + 0x48) = 0;
    }
    lVar23 = *(long *)(local_a8 + 0x30);
    *(undefined8 *)(local_a8 + 0x30) = 0;
    if ((bVar5 >> 5 & 1) != 0) {
      sqlite3SetJoinExpr(lVar23,uVar11);
    }
    if (lVar23 != 0) {
      if (*(long *)(puVar25 + 0x30) != 0) {
        lVar23 = sqlite3PExpr(param_1,0x2c,lVar23);
      }
      *(long *)(puVar25 + 0x30) = lVar23;
    }
    if (*(char *)(lVar21 + 99) == '\0') {
      local_78 = *(undefined8 *)(local_a8 + 0x20);
      local_88 = (code *)CONCAT44(uVar11,iVar2);
      local_80 = (code *)CONCAT44(local_80._4_4_,local_d4);
      local_90 = param_1;
      substSelect(&local_90,puVar25,0);
    }
    *(uint *)(puVar25 + 4) = *(uint *)(puVar25 + 4) | *(uint *)(local_a8 + 4) & 0x100;
    if (*(long *)(local_a8 + 0x60) != 0) {
      *(long *)(puVar25 + 0x60) = *(long *)(local_a8 + 0x60);
      *(undefined8 *)(local_a8 + 0x60) = 0;
    }
    if (bVar6) {
      lVar28 = lVar28 + 8 + (long)iVar9 * 0x70;
      do {
        recomputeColumnsUsed(puVar25,lVar28);
        uVar17 = uVar17 - 1;
        lVar28 = lVar28 + 0x70;
      } while (uVar17 != 0);
    }
    puVar25 = *(undefined1 **)(puVar25 + 0x50);
    local_a8 = *(long *)(local_a8 + 0x50);
  } while (puVar25 != (undefined1 *)0x0);
  local_70 = 0;
  uStack_68 = 0;
  local_88 = agginfoPersistExprCb;
  local_80 = sqlite3SelectWalkNoop;
  local_78 = 0;
  local_90 = param_1;
  sqlite3WalkSelect(&local_90,lVar18);
  if (lVar18 == 0) {
    return 1;
  }
  clearSelect(lVar21,lVar18,1);
  return 1;
}

