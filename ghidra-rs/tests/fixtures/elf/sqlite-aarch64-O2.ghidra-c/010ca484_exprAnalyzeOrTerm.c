
void exprAnalyzeOrTerm(undefined8 param_1,undefined8 *param_2,int param_3)

{
  bool bVar1;
  int iVar2;
  undefined2 uVar3;
  bool bVar4;
  char cVar5;
  char cVar6;
  undefined4 uVar7;
  int iVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  undefined1 *puVar11;
  undefined8 uVar12;
  long lVar13;
  ushort uVar14;
  int iVar15;
  uint uVar16;
  long lVar17;
  ulong uVar18;
  undefined8 uVar19;
  long lVar20;
  undefined8 *puVar21;
  ulong uVar22;
  uint uVar23;
  long *plVar24;
  undefined8 *puVar25;
  long lVar26;
  ulong uVar27;
  long *plVar28;
  long lVar29;
  long *plVar30;
  int iVar31;
  ushort *puVar32;
  int *piVar33;
  undefined8 *puVar34;
  long *plVar35;
  ulong local_98;
  
  puVar34 = (undefined8 *)*param_2;
  plVar30 = (long *)(param_2[4] + (long)param_3 * 0x38);
  plVar24 = (long *)*puVar34;
  lVar17 = *plVar24;
  lVar26 = *plVar30;
  if (lVar17 == 0) {
    puVar9 = (undefined8 *)sqlite3Malloc(0x1f0);
joined_r0x010ca504:
    if (puVar9 == (undefined8 *)0x0) {
LAB_010ca540:
      plVar30[4] = 0;
      return;
    }
  }
  else {
    if (*(ushort *)(lVar17 + 0x19c) < 0x1f0) {
      if (*(int *)(lVar17 + 0x198) == 0) {
        *(int *)(lVar17 + 0x1ac) = *(int *)(lVar17 + 0x1ac) + 1;
      }
      else if (*(char *)(lVar17 + 99) != '\0') goto LAB_010ca540;
LAB_010ca530:
      puVar9 = (undefined8 *)dbMallocRawFinish(lVar17,0x1f0);
      goto joined_r0x010ca504;
    }
    puVar9 = *(undefined8 **)(lVar17 + 0x1c0);
    if (puVar9 == (undefined8 *)0x0) {
      puVar9 = *(undefined8 **)(lVar17 + 0x1b8);
      if (puVar9 == (undefined8 *)0x0) {
        *(int *)(lVar17 + 0x1b0) = *(int *)(lVar17 + 0x1b0) + 1;
        goto LAB_010ca530;
      }
      *(undefined8 *)(lVar17 + 0x1b8) = *puVar9;
    }
    else {
      *(undefined8 *)(lVar17 + 0x1c0) = *puVar9;
    }
    *(int *)(lVar17 + 0x1a8) = *(int *)(lVar17 + 0x1a8) + 1;
  }
  puVar9[3] = 0;
  puVar9[2] = 0;
  puVar9[5] = 0;
  puVar9[4] = 0;
  puVar9[7] = 0;
  puVar9[6] = 0;
  puVar9[9] = 0;
  puVar9[8] = 0;
  puVar9[0xb] = 0;
  puVar9[10] = 0;
  puVar9[0xd] = 0;
  puVar9[0xc] = 0;
  puVar9[0xf] = 0;
  puVar9[0xe] = 0;
  puVar9[0x11] = 0;
  puVar9[0x10] = 0;
  puVar9[0x13] = 0;
  puVar9[0x12] = 0;
  puVar9[0x15] = 0;
  puVar9[0x14] = 0;
  puVar9[0x17] = 0;
  puVar9[0x16] = 0;
  puVar9[0x19] = 0;
  puVar9[0x18] = 0;
  puVar9[0x1b] = 0;
  puVar9[0x1a] = 0;
  puVar9[0x1d] = 0;
  puVar9[0x1c] = 0;
  puVar9[0x1f] = 0;
  puVar9[0x1e] = 0;
  puVar9[0x21] = 0;
  puVar9[0x20] = 0;
  puVar9[0x23] = 0;
  puVar9[0x22] = 0;
  puVar9[0x25] = 0;
  puVar9[0x24] = 0;
  puVar9[0x27] = 0;
  puVar9[0x26] = 0;
  puVar9[0x29] = 0;
  puVar9[0x28] = 0;
  puVar9[0x2b] = 0;
  puVar9[0x2a] = 0;
  puVar9[0x2d] = 0;
  puVar9[0x2c] = 0;
  puVar9[0x2f] = 0;
  puVar9[0x2e] = 0;
  puVar9[0x31] = 0;
  puVar9[0x30] = 0;
  puVar9[0x33] = 0;
  puVar9[0x32] = 0;
  puVar9[0x35] = 0;
  puVar9[0x34] = 0;
  puVar9[0x37] = 0;
  puVar9[0x36] = 0;
  puVar9[0x39] = 0;
  puVar9[0x38] = 0;
  puVar9[0x3b] = 0;
  puVar9[0x3a] = 0;
  puVar9[0x3d] = 0;
  puVar9[0x3c] = 0;
  puVar9[1] = 0;
  *puVar9 = 0;
  uVar14 = *(ushort *)((long)plVar30 + 0x12);
  plVar30[4] = (long)puVar9;
  *(undefined1 *)((long)puVar9 + 0x11) = 0;
  *puVar9 = puVar34;
  puVar9[1] = 0;
  *(ushort *)((long)plVar30 + 0x12) = uVar14 | 0x10;
  puVar9[0x20] = 0;
  puVar9[0x1f] = 0;
  puVar9[0x1e] = 0;
  puVar9[0x1d] = 0;
  puVar9[0x1c] = 0;
  puVar9[0x1b] = 0;
  puVar9[0x1a] = 0;
  puVar9[0x19] = 0;
  puVar9[0x18] = 0;
  puVar9[0x17] = 0;
  puVar9[0x16] = 0;
  puVar9[0x15] = 0;
  puVar9[0x14] = 0;
  puVar9[0x13] = 0;
  puVar9[0x12] = 0;
  puVar9[0x11] = 0;
  puVar9[0x10] = 0;
  puVar9[0xf] = 0;
  puVar9[0xe] = 0;
  puVar9[0xd] = 0;
  puVar9[0xc] = 0;
  puVar9[0xb] = 0;
  puVar9[10] = 0;
  puVar9[9] = 0;
  puVar9[8] = 0;
  puVar9[7] = 0;
  puVar9[6] = 0;
  puVar9[5] = 0;
  puVar9[0x22] = 0;
  puVar9[0x21] = 0;
  puVar9[0x24] = 0;
  puVar9[0x23] = 0;
  puVar9[0x26] = 0;
  puVar9[0x25] = 0;
  puVar9[0x28] = 0;
  puVar9[0x27] = 0;
  puVar9[0x2a] = 0;
  puVar9[0x29] = 0;
  puVar9[0x2c] = 0;
  puVar9[0x2b] = 0;
  puVar9[0x2e] = 0;
  puVar9[0x2d] = 0;
  puVar9[0x30] = 0;
  puVar9[0x2f] = 0;
  puVar9[0x32] = 0;
  puVar9[0x31] = 0;
  puVar9[0x34] = 0;
  puVar9[0x33] = 0;
  puVar9[0x36] = 0;
  puVar9[0x35] = 0;
  puVar9[0x38] = 0;
  puVar9[0x37] = 0;
  puVar9[0x3a] = 0;
  puVar9[0x39] = 0;
  puVar9[0x3c] = 0;
  puVar9[0x3b] = 0;
  *(undefined8 *)((long)puVar9 + 0x14) = 0x800000000;
  puVar9[4] = puVar9 + 5;
  sqlite3WhereSplit(puVar9,lVar26,0x2b);
  if (0 < *(int *)((long)puVar9 + 0x14)) {
    uVar16 = *(int *)((long)puVar9 + 0x14) + 1;
    do {
      exprAnalyze(param_1,puVar9,uVar16 - 2);
      uVar16 = uVar16 - 1;
    } while (1 < uVar16);
  }
  if (*(char *)(lVar17 + 99) != '\0') {
    return;
  }
  iVar8 = *(int *)((long)puVar9 + 0x14);
  if (iVar8 < 1) {
    local_98 = 0xffffffffffffffff;
    puVar9[0x3d] = 0xffffffffffffffff;
    *(undefined2 *)((long)plVar30 + 0x14) = 0x200;
    *(undefined4 *)((long)plVar30 + 0x1c) = 0xffffffff;
  }
  else {
    puVar25 = (undefined8 *)puVar9[4];
    local_98 = 0xffffffffffffffff;
    uVar27 = 0xffffffffffffffff;
    do {
      if ((*(ushort *)((long)puVar25 + 0x14) & 0x1ff) == 0) {
        if (*(ushort *)(lVar17 + 0x19c) < 0x1e8) {
          if (*(int *)(lVar17 + 0x198) == 0) {
            *(int *)(lVar17 + 0x1ac) = *(int *)(lVar17 + 0x1ac) + 1;
LAB_010ca7f4:
            puVar10 = (undefined8 *)dbMallocRawFinish(lVar17,0x1e8);
            if (puVar10 != (undefined8 *)0x0) goto LAB_010ca808;
          }
          else if (*(char *)(lVar17 + 99) == '\0') goto LAB_010ca7f4;
          local_98 = 0;
        }
        else {
          puVar10 = *(undefined8 **)(lVar17 + 0x1c0);
          if (puVar10 == (undefined8 *)0x0) {
            puVar10 = *(undefined8 **)(lVar17 + 0x1b8);
            if (puVar10 == (undefined8 *)0x0) {
              *(int *)(lVar17 + 0x1b0) = *(int *)(lVar17 + 0x1b0) + 1;
              goto LAB_010ca7f4;
            }
            *(undefined8 *)(lVar17 + 0x1b8) = *puVar10;
          }
          else {
            *(undefined8 *)(lVar17 + 0x1c0) = *puVar10;
          }
          *(int *)(lVar17 + 0x1a8) = *(int *)(lVar17 + 0x1a8) + 1;
LAB_010ca808:
          *(undefined2 *)((long)puVar25 + 0x14) = 0x400;
          *(undefined4 *)((long)puVar25 + 0x1c) = 0xffffffff;
          *(ushort *)((long)puVar25 + 0x12) = *(ushort *)((long)puVar25 + 0x12) | 0x20;
          puVar25[4] = puVar10;
          puVar10[0x20] = 0;
          puVar10[0x1f] = 0;
          puVar10[0x1e] = 0;
          puVar10[0x1d] = 0;
          puVar10[0x1c] = 0;
          puVar10[0x1b] = 0;
          puVar10[0x1a] = 0;
          puVar10[0x19] = 0;
          puVar10[0x18] = 0;
          puVar10[0x17] = 0;
          puVar10[0x16] = 0;
          puVar10[0x15] = 0;
          puVar10[0x14] = 0;
          puVar10[0x13] = 0;
          puVar10[0x12] = 0;
          puVar10[0x11] = 0;
          puVar10[0x10] = 0;
          puVar10[0xf] = 0;
          puVar10[0xe] = 0;
          puVar10[0xd] = 0;
          puVar10[0xc] = 0;
          puVar10[0xb] = 0;
          puVar10[10] = 0;
          puVar10[9] = 0;
          puVar10[8] = 0;
          puVar10[7] = 0;
          puVar10[6] = 0;
          puVar10[5] = 0;
          puVar10[0x22] = 0;
          puVar10[0x21] = 0;
          puVar10[0x24] = 0;
          puVar10[0x23] = 0;
          puVar10[0x26] = 0;
          puVar10[0x25] = 0;
          puVar10[0x28] = 0;
          puVar10[0x27] = 0;
          puVar10[0x2a] = 0;
          puVar10[0x29] = 0;
          puVar10[0x2c] = 0;
          puVar10[0x2b] = 0;
          puVar10[0x2e] = 0;
          puVar10[0x2d] = 0;
          puVar10[0x30] = 0;
          puVar10[0x2f] = 0;
          puVar10[0x32] = 0;
          puVar10[0x31] = 0;
          puVar10[0x34] = 0;
          puVar10[0x33] = 0;
          puVar10[0x36] = 0;
          puVar10[0x35] = 0;
          puVar10[0x38] = 0;
          puVar10[0x37] = 0;
          puVar10[0x3a] = 0;
          puVar10[0x39] = 0;
          puVar10[0x3c] = 0;
          puVar10[0x3b] = 0;
          uVar19 = *param_2;
          uVar12 = *puVar25;
          *(undefined1 *)((long)puVar10 + 0x11) = 0;
          *puVar10 = uVar19;
          puVar10[1] = 0;
          *(undefined8 *)((long)puVar10 + 0x14) = 0x800000000;
          puVar10[4] = puVar10 + 5;
          sqlite3WhereSplit(puVar10,uVar12,0x2c);
          if (0 < *(int *)((long)puVar10 + 0x14)) {
            uVar16 = *(int *)((long)puVar10 + 0x14) + 1;
            do {
              exprAnalyze(param_1,puVar10,uVar16 - 2);
              uVar16 = uVar16 - 1;
            } while (1 < uVar16);
          }
          cVar5 = *(char *)(lVar17 + 99);
          puVar10[1] = param_2;
          if ((cVar5 != '\0') || (*(int *)((long)puVar10 + 0x14) < 1)) {
            puVar9[0x3d] = 0;
            *(undefined2 *)((long)plVar30 + 0x14) = 0x200;
            *(undefined4 *)((long)plVar30 + 0x1c) = 0xffffffff;
            return;
          }
          puVar21 = (undefined8 *)puVar10[4];
          iVar15 = 0;
          uVar22 = 0;
          do {
            if (((*(byte *)*puVar21 < 0x3a &&
                  (1L << ((ulong)*(byte *)*puVar21 & 0x3f) & 0x3e6200000000000U) != 0) ||
                (*(short *)((long)puVar21 + 0x14) == 0x40)) &&
               (0 < (int)*(uint *)((long)puVar34 + 0x254))) {
              uVar18 = 0;
              do {
                if (*(int *)((long)puVar34 + uVar18 * 4 + 600) == *(int *)((long)puVar21 + 0x1c)) {
                  uVar22 = 1L << (uVar18 & 0x3f) | uVar22;
                  break;
                }
                uVar18 = uVar18 + 1;
              } while (*(uint *)((long)puVar34 + 0x254) != uVar18);
            }
            iVar15 = iVar15 + 1;
            puVar21 = puVar21 + 7;
          } while (iVar15 != *(int *)((long)puVar10 + 0x14));
          uVar27 = uVar22 & uVar27;
          local_98 = 0;
        }
      }
      else if ((*(ushort *)((long)puVar25 + 0x12) >> 3 & 1) == 0) {
        uVar16 = *(uint *)((long)puVar34 + 0x254);
        if ((int)uVar16 < 1) {
          uVar22 = 0;
        }
        else {
          uVar22 = 0;
          do {
            if (*(int *)((long)puVar34 + uVar22 * 4 + 600) == *(int *)((long)puVar25 + 0x1c)) {
              uVar22 = 1L << (uVar22 & 0x3f);
              goto joined_r0x010ca75c;
            }
            uVar22 = uVar22 + 1;
          } while (uVar16 != uVar22);
          uVar22 = 0;
joined_r0x010ca75c:
          if ((*(ushort *)((long)puVar25 + 0x12) >> 1 & 1) != 0) {
            uVar18 = 0;
            do {
              if (*(int *)((long)puVar34 + uVar18 * 4 + 600) ==
                  *(int *)(puVar9[4] + (long)*(int *)(puVar25 + 3) * 0x38 + 0x1c)) {
                uVar22 = 1L << (uVar18 & 0x3f) | uVar22;
                break;
              }
              uVar18 = uVar18 + 1;
            } while (uVar16 != uVar18);
          }
        }
        uVar18 = uVar22 & local_98;
        uVar27 = uVar22 & uVar27;
        local_98 = 0;
        if ((*(ushort *)((long)puVar25 + 0x14) & 2) != 0) {
          local_98 = uVar18;
        }
      }
      if (iVar8 < 2) break;
      iVar8 = iVar8 + -1;
      puVar25 = puVar25 + 7;
    } while (uVar27 != 0);
    puVar9[0x3d] = uVar27;
    *(undefined2 *)((long)plVar30 + 0x14) = 0x200;
    *(undefined4 *)((long)plVar30 + 0x1c) = 0xffffffff;
    if (uVar27 == 0) goto LAB_010cabdc;
  }
  iVar8 = *(int *)((long)puVar9 + 0x14);
  *(undefined1 *)((long)param_2 + 0x11) = 1;
  if (iVar8 == 2) {
    plVar30 = (long *)puVar9[4];
    lVar13 = 0;
LAB_010caa38:
    if (*(short *)((long)plVar30 + 0x14) == 0x400) {
      if ((*(int *)(plVar30[4] + 0x14) <= lVar13) ||
         (lVar29 = *(long *)(plVar30[4] + 0x20), lVar29 == 0)) goto LAB_010cabdc;
      plVar35 = (long *)(lVar29 + lVar13 * 0x38);
    }
    else {
      plVar35 = plVar30;
      if (lVar13 != 0) goto LAB_010cabdc;
    }
    lVar29 = 0;
    lVar13 = lVar13 + 1;
    do {
      if (*(short *)((long)plVar30 + 0x4c) == 0x400) {
        if ((*(int *)(plVar30[0xb] + 0x14) <= lVar29) ||
           (lVar20 = *(long *)(plVar30[0xb] + 0x20), plVar28 = (long *)(lVar20 + lVar29 * 0x38),
           lVar20 == 0)) goto LAB_010caa38;
      }
      else {
        plVar28 = plVar30 + 7;
        if (lVar29 != 0) goto LAB_010caa38;
      }
      if (((((((*(ushort *)((long)plVar28 + 0x12) | *(ushort *)((long)plVar35 + 0x12)) >> 7 & 1) ==
              0) && ((*(ushort *)((long)plVar35 + 0x14) & 0x3e) != 0)) &&
           ((*(ushort *)((long)plVar28 + 0x14) & 0x3e) != 0)) &&
          ((uVar14 = *(ushort *)((long)plVar28 + 0x14) | *(ushort *)((long)plVar35 + 0x14),
           (uVar14 & 0xffe5) == 0 || ((uVar14 & 0xffd9) == 0)))) &&
         ((iVar8 = sqlite3ExprCompare(0,*(undefined8 *)(*plVar35 + 0x10),
                                      *(undefined8 *)(*plVar28 + 0x10),0xffffffff), iVar8 == 0 &&
          (iVar8 = sqlite3ExprCompare(0,*(undefined8 *)(*plVar35 + 0x18),
                                      *(undefined8 *)(*plVar28 + 0x18),0xffffffff), iVar8 == 0)))) {
        uVar23 = (uint)uVar14;
        uVar16 = 0x20;
        if ((uVar14 & 0x18) != 0) {
          uVar16 = 8;
        }
        if ((uVar23 + 0x3f & uVar23) != 0) {
          uVar23 = uVar16;
        }
        if ((*plVar35 != 0) &&
           (puVar11 = (undefined1 *)exprDup(**(undefined8 **)*param_2,*plVar35,0,0),
           puVar11 != (undefined1 *)0x0)) {
          iVar8 = 0x34;
          do {
            uVar16 = iVar8 - 0x34;
            iVar8 = iVar8 + 1;
          } while (2 << (ulong)(uVar16 & 0x1f) != uVar23);
          *puVar11 = (char)iVar8;
          uVar7 = whereClauseInsert(param_2,puVar11,3);
          exprAnalyze(param_1,param_2,uVar7);
        }
      }
      plVar30 = (long *)puVar9[4];
      lVar29 = lVar29 + 1;
    } while( true );
  }
LAB_010cabdc:
  if (local_98 == 0) {
    return;
  }
  bVar4 = false;
  iVar8 = -1;
  iVar15 = 0;
LAB_010cabf4:
  if (0 < *(int *)((long)puVar9 + 0x14)) {
    plVar30 = (long *)puVar9[4];
    puVar32 = (ushort *)((long)plVar30 + 0x12);
    iVar31 = *(int *)((long)puVar9 + 0x14);
    do {
      iVar2 = *(int *)((long)plVar30 + 0x1c);
      *(ushort *)((long)plVar30 + 0x12) = *(ushort *)((long)plVar30 + 0x12) & 0xffbf;
      if ((iVar2 != iVar8) && (0 < (int)*(uint *)((long)puVar34 + 0x254))) {
        uVar27 = 0;
        do {
          if (*(int *)((long)puVar34 + uVar27 * 4 + 600) == iVar2) {
            if ((local_98 >> (uVar27 & 0x3f) & 1) != 0) {
              lVar13 = plVar30[4];
              uVar12 = *(undefined8 *)(*plVar30 + 0x10);
              goto LAB_010caca0;
            }
            break;
          }
          uVar27 = uVar27 + 1;
        } while (*(uint *)((long)puVar34 + 0x254) != uVar27);
      }
      plVar30 = plVar30 + 7;
      puVar32 = puVar32 + 0x1c;
      bVar1 = 1 < iVar31;
      iVar31 = iVar31 + -1;
    } while (bVar1);
  }
  goto LAB_010cad34;
LAB_010caca0:
  do {
    if (*(int *)(puVar32 + 5) == iVar2) {
      if (*(int *)(puVar32 + 7) == (int)lVar13) {
        lVar29 = *(long *)(puVar32 + -9);
        if ((int)lVar13 == -2) {
          iVar8 = sqlite3ExprCompare(plVar24,*(undefined8 *)(lVar29 + 0x10),uVar12,0xffffffff);
          if (iVar8 != 0) goto LAB_010cad10;
          lVar29 = *(long *)(puVar32 + -9);
        }
        cVar5 = sqlite3ExprAffinity(*(undefined8 *)(lVar29 + 0x18));
        cVar6 = sqlite3ExprAffinity(*(undefined8 *)(lVar29 + 0x10));
        if ((cVar5 == '\0') || (cVar5 == cVar6)) {
          uVar14 = *puVar32 | 0x40;
          goto LAB_010cac90;
        }
      }
LAB_010cad10:
      bVar4 = false;
      goto LAB_010cad1c;
    }
    uVar14 = *puVar32 & 0xffbf;
LAB_010cac90:
    iVar31 = iVar31 + -1;
    *puVar32 = uVar14;
    puVar32 = puVar32 + 0x1c;
  } while (0 < iVar31);
  bVar4 = true;
LAB_010cad1c:
  bVar1 = iVar15 != 0;
  iVar8 = iVar2;
  iVar15 = iVar15 + 1;
  if (bVar4 || bVar1) goto LAB_010cad34;
  goto LAB_010cabf4;
LAB_010cad34:
  if (!bVar4) {
    return;
  }
  if (*(int *)((long)puVar9 + 0x14) < 1) {
    piVar33 = (int *)0x0;
    lVar13 = 0;
  }
  else {
    plVar30 = (long *)puVar9[4];
    lVar13 = 0;
    piVar33 = (int *)0x0;
    uVar16 = *(int *)((long)puVar9 + 0x14) + 1;
    do {
      if ((*(ushort *)((long)plVar30 + 0x12) >> 6 & 1) != 0) {
        if (*(long *)(*plVar30 + 0x18) == 0) {
          uVar12 = 0;
          puVar9 = (undefined8 *)*puVar34;
          if (piVar33 == (int *)0x0) goto LAB_010cad60;
LAB_010cadc8:
          iVar8 = *piVar33;
          if (iVar8 < piVar33[1]) {
            *piVar33 = iVar8 + 1;
            (piVar33 + (long)iVar8 * 6 + 4)[0] = 0;
            (piVar33 + (long)iVar8 * 6 + 4)[1] = 0;
            (piVar33 + (long)iVar8 * 6 + 6)[0] = 0;
            (piVar33 + (long)iVar8 * 6 + 6)[1] = 0;
            *(undefined8 *)(piVar33 + (long)iVar8 * 6 + 2) = uVar12;
          }
          else {
            piVar33 = (int *)sqlite3ExprListAppendGrow(*puVar9,piVar33);
          }
        }
        else {
          uVar12 = exprDup(lVar17,*(long *)(*plVar30 + 0x18),0,0);
          puVar9 = (undefined8 *)*puVar34;
          if (piVar33 != (int *)0x0) goto LAB_010cadc8;
LAB_010cad60:
          piVar33 = (int *)sqlite3ExprListAppendNew(*puVar9,uVar12);
        }
        lVar13 = *(long *)(*plVar30 + 0x10);
      }
      uVar16 = uVar16 - 1;
      plVar30 = plVar30 + 7;
    } while (1 < uVar16);
    if (lVar13 == 0) {
      lVar13 = 0;
    }
    else {
      lVar13 = exprDup(lVar17,lVar13,0,0);
    }
  }
  puVar34 = (undefined8 *)sqlite3DbMallocRawNN(*plVar24,0x48);
  if (puVar34 != (undefined8 *)0x0) {
    puVar34[8] = 0;
    puVar34[1] = 0;
    *puVar34 = 0;
    puVar34[3] = 0;
    puVar34[2] = 0;
    *(undefined1 *)puVar34 = 0x31;
    puVar34[5] = 0;
    puVar34[4] = 0;
    puVar34[7] = 0;
    puVar34[6] = 0;
    *(undefined2 *)((long)puVar34 + 0x32) = 0xffff;
    if (lVar13 != 0) {
      uVar16 = *(uint *)(lVar13 + 4);
      puVar34[2] = lVar13;
      *(uint *)((long)puVar34 + 4) = uVar16 & 0x200104;
    }
    exprSetHeight(puVar34);
    if (*(int *)(*plVar24 + 0x94) < *(int *)(puVar34 + 5)) {
      sqlite3ErrorMsg(plVar24,"Expression tree is too large (maximum depth %d)");
    }
    uVar16 = *(uint *)(lVar26 + 4);
    uVar7 = *(undefined4 *)(lVar26 + 0x34);
    puVar34[4] = piVar33;
    *(undefined4 *)((long)puVar34 + 0x34) = uVar7;
    *(uint *)((long)puVar34 + 4) = *(uint *)((long)puVar34 + 4) | uVar16 & 1;
    iVar8 = whereClauseInsert(param_2,puVar34,3);
    exprAnalyze(param_1,param_2,iVar8);
    lVar26 = param_2[4] + (long)param_3 * 0x38;
    lVar17 = param_2[4] + (long)iVar8 * 0x38;
    uVar3 = *(undefined2 *)(lVar26 + 0x10);
    cVar5 = *(char *)(lVar26 + 0x16);
    *(int *)(lVar17 + 0x18) = param_3;
    *(undefined2 *)(lVar17 + 0x10) = uVar3;
    *(char *)(lVar26 + 0x16) = cVar5 + '\x01';
    return;
  }
  if (lVar13 != 0) {
    sqlite3ExprDeleteNN(*plVar24,lVar13);
  }
  if (piVar33 == (int *)0x0) {
    return;
  }
  exprListDeleteNN(lVar17,piVar33);
  return;
}

