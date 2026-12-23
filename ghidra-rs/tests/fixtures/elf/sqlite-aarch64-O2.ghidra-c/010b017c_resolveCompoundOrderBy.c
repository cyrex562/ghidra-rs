
undefined8 resolveCompoundOrderBy(long *param_1,long param_2)

{
  int iVar1;
  byte bVar2;
  undefined1 uVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  ulong uVar8;
  uint *puVar9;
  char *pcVar10;
  char *pcVar11;
  ulong uVar12;
  long lVar13;
  byte *pbVar14;
  ulong uVar15;
  byte *pbVar16;
  byte *pbVar17;
  uint *puVar18;
  int *piVar19;
  char *pcVar20;
  long lVar21;
  long lVar22;
  uint *puVar23;
  long lVar24;
  int iVar25;
  int local_d4;
  long *local_d0;
  undefined8 uStack_c8;
  int *local_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  long *local_98;
  code *pcStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  long **local_70;
  
  puVar23 = *(uint **)(param_2 + 0x48);
  if (puVar23 == (uint *)0x0) {
    return 0;
  }
  lVar24 = *param_1;
  uVar6 = *puVar23;
  uVar8 = (ulong)uVar6;
  if (*(int *)(lVar24 + 0x90) < (int)uVar6) {
    sqlite3ErrorMsg(param_1,"too many terms in ORDER BY clause");
    return 1;
  }
  if (0 < (int)uVar6) {
    if (uVar6 == 1) {
      uVar12 = 0;
    }
    else {
      uVar12 = uVar8 & 0x7ffffffe;
      uVar15 = uVar8 & 0x7ffffffe;
      pbVar14 = (byte *)((long)puVar23 + 0x31);
      do {
        uVar15 = uVar15 - 2;
        pbVar14[-0x18] = pbVar14[-0x18] & 0xfb;
        *pbVar14 = *pbVar14 & 0xfb;
        pbVar14 = pbVar14 + 0x30;
      } while (uVar15 != 0);
      if (uVar12 == uVar8) goto LAB_010b0240;
    }
    lVar13 = uVar8 - uVar12;
    pbVar14 = (byte *)((long)puVar23 + uVar12 * 0x18 + 0x19);
    do {
      lVar13 = lVar13 + -1;
      *pbVar14 = *pbVar14 & 0xfb;
      pbVar14 = pbVar14 + 0x18;
    } while (lVar13 != 0);
  }
LAB_010b0240:
  *(undefined8 *)(param_2 + 0x58) = 0;
  lVar13 = *(long *)(param_2 + 0x50);
  while (lVar21 = lVar13, lVar21 != 0) {
    *(long *)(lVar21 + 0x58) = param_2;
    param_2 = lVar21;
    lVar13 = *(long *)(lVar21 + 0x50);
  }
LAB_010b0278:
  if ((int)uVar8 < 1) {
    return 0;
  }
  puVar9 = *(uint **)(param_2 + 0x20);
  iVar25 = 0;
  puVar18 = puVar23 + 2;
  bVar4 = false;
LAB_010b02dc:
  local_d4 = -1;
  if ((*(byte *)((long)puVar18 + 0x11) >> 2 & 1) == 0) {
    for (pcVar20 = *(char **)puVar18; pcVar20 != (char *)0x0; pcVar20 = *(char **)(pcVar20 + 0x10))
    {
      while( true ) {
        if ((*(uint *)(pcVar20 + 4) & 0x41000) == 0) {
          iVar5 = sqlite3ExprIsInteger(pcVar20,&local_d4);
          if (iVar5 != 0) {
            if ((local_d4 < 1) || (iVar5 = local_d4, (int)*puVar9 < local_d4)) {
              sqlite3ErrorMsg(param_1,"%r %s BY term out of range - should be between 1 and %d",
                              iVar25 + 1,"ORDER");
              return 1;
            }
            goto LAB_010b0424;
          }
          if ((*pcVar20 != ';') || ((int)*puVar9 < 1)) goto LAB_010b03ec;
          pbVar14 = *(byte **)(pcVar20 + 8);
          uVar8 = 0;
          goto LAB_010b038c;
        }
        if ((*(uint *)(pcVar20 + 4) >> 0x12 & 1) == 0) break;
        pcVar20 = *(char **)(*(long *)(pcVar20 + 0x20) + 8);
        if (pcVar20 == (char *)0x0) goto LAB_010b02c8;
      }
    }
  }
  goto LAB_010b02c8;
LAB_010b038c:
  do {
    if ((*(byte *)((long)puVar9 + uVar8 * 0x18 + 0x19) & 3) == 0) {
      pbVar16 = *(byte **)(puVar9 + uVar8 * 6 + 4);
      if (pbVar16 == (byte *)0x0) {
        if (pbVar14 == (byte *)0x0) {
LAB_010b03e4:
          iVar5 = (int)uVar8 + 1;
          goto LAB_010b041c;
        }
      }
      else if (pbVar14 != (byte *)0x0) {
        pbVar17 = pbVar14;
        do {
          bVar2 = *pbVar16;
          if (bVar2 == *pbVar17) {
            if (bVar2 == 0) goto LAB_010b03e4;
          }
          else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar17]) break;
          pbVar16 = pbVar16 + 1;
          pbVar17 = pbVar17 + 1;
        } while( true );
      }
    }
    uVar8 = uVar8 + 1;
  } while (uVar8 != *puVar9);
LAB_010b03ec:
  lVar13 = exprDup(lVar24,pcVar20,0,0);
  iVar5 = 0;
  if (*(char *)(lVar24 + 99) == '\0') {
    piVar19 = *(int **)(param_2 + 0x20);
    uStack_a0 = 0;
    uStack_b0 = 0;
    local_b8 = 0;
    uStack_c8 = *(undefined8 *)(param_2 + 0x28);
    lVar21 = *param_1;
    local_a8 = 0x80081;
    uVar3 = *(undefined1 *)(lVar21 + 0x67);
    *(undefined1 *)(lVar21 + 0x67) = 1;
    local_d0 = param_1;
    local_c0 = piVar19;
    iVar5 = sqlite3ResolveExprNames(&local_d0);
    *(undefined1 *)(lVar21 + 0x67) = uVar3;
    if ((iVar5 == 0) && (0 < *piVar19)) {
      lVar21 = 0;
      lVar22 = 8;
      do {
        uVar6 = sqlite3ExprCompare(0,*(undefined8 *)((long)piVar19 + lVar22),lVar13,0xffffffff);
        if (uVar6 < 2) {
          iVar5 = (int)lVar21 + 1;
          if (*(byte *)((long)param_1 + 0x10c) < 2) goto joined_r0x010b0510;
          lVar21 = *param_1;
          local_70 = &local_d0;
          piVar19 = *(int **)(param_2 + 0x20);
          uVar3 = *(undefined1 *)(lVar21 + 0x67);
          uStack_a0 = 0;
          uStack_c8 = *(undefined8 *)(param_2 + 0x28);
          *(undefined1 *)(lVar21 + 0x67) = 1;
          local_a8 = 0x80081;
          uStack_b0 = 0;
          local_b8 = 0;
          iVar1 = *(int *)((long)param_1 + 0x114) + *(int *)(pcVar20 + 0x28);
          *(int *)((long)param_1 + 0x114) = iVar1;
          pcStack_90 = resolveExprStep;
          local_88 = 0;
          uStack_80 = 0;
          local_c0 = piVar19;
          local_98 = param_1;
          if (*(int *)(lVar21 + 0x94) < iVar1) {
            local_d0 = param_1;
            sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
          }
          else {
            local_d0 = param_1;
            walkExpr(&local_98,pcVar20);
            *(int *)((long)local_98 + 0x114) =
                 *(int *)((long)local_98 + 0x114) - *(int *)(pcVar20 + 0x28);
            *(uint *)(pcVar20 + 4) = *(uint *)(pcVar20 + 4) | (uint)local_a8 & 0x8010;
            if (uStack_b0._4_4_ < 1) {
              lVar22 = local_98[6];
              *(undefined1 *)(lVar21 + 0x67) = uVar3;
              if ((0 < (int)lVar22) || (*piVar19 < 1)) goto joined_r0x010b0510;
              lVar21 = 0;
              lVar22 = 8;
              goto LAB_010b067c;
            }
          }
          *(undefined1 *)(lVar21 + 0x67) = uVar3;
          goto joined_r0x010b0510;
        }
        lVar21 = lVar21 + 1;
        lVar22 = lVar22 + 0x18;
      } while (lVar21 < *piVar19);
    }
    iVar5 = 0;
  }
  goto joined_r0x010b0510;
  while( true ) {
    lVar21 = lVar21 + 1;
    lVar22 = lVar22 + 0x18;
    if (*piVar19 <= lVar21) break;
LAB_010b067c:
    uVar6 = sqlite3ExprCompare(0,*(undefined8 *)((long)piVar19 + lVar22),pcVar20,0xffffffff);
    if (uVar6 < 2) break;
  }
joined_r0x010b0510:
  if (lVar13 != 0) {
    sqlite3ExprDeleteNN(lVar24);
  }
LAB_010b041c:
  if (iVar5 < 1) {
    bVar4 = true;
  }
  else {
LAB_010b0424:
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      puVar7 = (undefined8 *)sqlite3DbMallocRawNN(lVar24,0x49);
      if (puVar7 == (undefined8 *)0x0) {
        return 1;
      }
      puVar7[8] = 0;
      puVar7[1] = 0;
      *puVar7 = 0;
      puVar7[3] = 0;
      puVar7[2] = 0;
      *(undefined1 *)puVar7 = 0x9a;
      puVar7[5] = 0;
      puVar7[4] = 0;
      puVar7[7] = 0;
      puVar7[6] = 0;
      *(undefined2 *)((long)puVar7 + 0x32) = 0xffff;
      *(undefined1 *)(puVar7 + 9) = 0;
      puVar7[1] = puVar7 + 9;
      *(undefined4 *)(puVar7 + 5) = 1;
      *(undefined4 *)((long)puVar7 + 4) = 0x400;
      *(int *)(puVar7 + 1) = iVar5;
      pcVar11 = *(char **)puVar18;
      if (*(char **)puVar18 == pcVar20) {
        *(undefined8 **)puVar18 = puVar7;
      }
      else {
        do {
          pcVar10 = pcVar11;
          pcVar11 = *(char **)(pcVar10 + 0x10);
        } while (*pcVar11 == 'p');
        *(undefined8 **)(pcVar10 + 0x10) = puVar7;
      }
      sqlite3ExprDeleteNN(lVar24,pcVar20);
      *(short *)(puVar18 + 5) = (short)iVar5;
    }
    *(byte *)((long)puVar18 + 0x11) = *(byte *)((long)puVar18 + 0x11) | 4;
  }
LAB_010b02c8:
  uVar6 = *puVar23;
  uVar8 = (ulong)uVar6;
  iVar25 = iVar25 + 1;
  puVar18 = puVar18 + 6;
  if ((int)uVar6 <= iVar25) goto LAB_010b06b4;
  goto LAB_010b02dc;
LAB_010b06b4:
  param_2 = *(long *)(param_2 + 0x58);
  if ((param_2 == 0) || (!bVar4)) {
    if ((int)uVar6 < 1) {
      return 0;
    }
    iVar25 = 1;
    pbVar14 = (byte *)((long)puVar23 + 0x19);
    do {
      if ((*pbVar14 >> 2 & 1) == 0) {
        sqlite3ErrorMsg(param_1,"%r ORDER BY term does not match any column in the result set",
                        iVar25);
        return 1;
      }
      uVar8 = uVar8 - 1;
      iVar25 = iVar25 + 1;
      pbVar14 = pbVar14 + 0x18;
    } while (uVar8 != 0);
    return 0;
  }
  goto LAB_010b0278;
}

