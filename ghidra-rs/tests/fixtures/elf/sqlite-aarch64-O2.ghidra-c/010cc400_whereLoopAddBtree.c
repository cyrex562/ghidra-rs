
void whereLoopAddBtree(long *param_1,ulong param_2)

{
  bool bVar1;
  ushort uVar2;
  undefined8 *puVar3;
  long lVar4;
  ushort uVar5;
  bool bVar6;
  int iVar7;
  int iVar8;
  char *pcVar9;
  ushort uVar10;
  ulong uVar11;
  ushort *puVar12;
  ushort uVar13;
  short sVar14;
  short sVar15;
  int *piVar16;
  char cVar17;
  undefined4 uVar18;
  ulong uVar19;
  short *psVar20;
  long lVar21;
  long lVar22;
  short sVar23;
  long lVar24;
  ulong *puVar25;
  long *plVar26;
  long lVar27;
  char *pcVar28;
  undefined8 *puVar29;
  long *plVar30;
  ushort uVar31;
  long lVar32;
  char cVar33;
  undefined2 local_128 [2];
  undefined2 local_124;
  undefined2 local_122;
  undefined8 local_120;
  undefined2 *puStack_118;
  undefined2 *local_110;
  long local_108;
  undefined8 local_100;
  undefined8 uStack_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 local_d0;
  int6 iStack_c8;
  undefined2 uStack_c2;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 *local_b0;
  undefined4 local_a8;
  undefined8 local_a0;
  code *pcStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 **ppuStack_78;
  
  puVar25 = (ulong *)param_1[3];
  puVar3 = (undefined8 *)*param_1;
  lVar4 = param_1[1];
  lVar21 = puVar3[1] + (ulong)(byte)puVar25[2] * 0x70;
  local_128[0] = 0xffff;
  uVar5 = *(ushort *)(lVar21 + 0x45);
  lVar22 = *(long *)(lVar21 + 0x28);
  if ((uVar5 >> 1 & 1) == 0) {
    if (*(char *)(lVar22 + 0x30) < '\0') {
      puVar29 = *(undefined8 **)(lVar22 + 0x10);
    }
    else {
      local_122 = 0;
      local_120 = 0;
      uStack_e8 = 0;
      local_f0 = 0;
      local_d8 = 0;
      uStack_e0 = 0;
      local_d0 = 0;
      uStack_b8 = 0;
      puStack_118 = local_128;
      local_110 = &local_124;
      local_c0 = 0x3050001;
      local_124 = *(undefined2 *)(lVar22 + 0x3a);
      uStack_f8 = 0;
      local_100 = 0;
      _iStack_c8 = CONCAT26(1,(uint6)*(ushort *)(lVar22 + 0x3c) << 0x20);
      local_108 = lVar22;
      if ((uVar5 & 1) == 0) {
        uStack_f8 = *(undefined8 *)(lVar22 + 0x10);
      }
      puVar29 = &local_120;
    }
  }
  else {
    puVar29 = *(undefined8 **)(lVar21 + 0x70);
  }
  if ((param_1[4] == 0) && ((*(ushort *)((long)puVar3 + 0x3c) >> 5 & 1) == 0)) {
    iVar7 = 0;
    if ((-1 < *(char *)(*(long *)*puVar3 + 0x31)) || ((uVar5 & 3) != 0)) goto LAB_010cc750;
    if ((uVar5 & 0x28) == 0 && (*(byte *)(lVar22 + 0x30) & 0x80) == 0) {
      uVar5 = *(ushort *)(lVar22 + 0x3a);
      uVar11 = (ulong)uVar5;
      if ((short)uVar5 < 0xb) {
        uVar13 = 0;
      }
      else {
        sVar14 = 0x28;
        uVar19 = uVar11;
        if (0xff < uVar5) {
          do {
            uVar11 = uVar19 >> 4;
            sVar14 = sVar14 + 0x28;
            bVar1 = 0xfff < uVar19;
            uVar19 = uVar11;
          } while (bVar1);
        }
        uVar19 = uVar11;
        if (0xf < uVar11) {
          do {
            uVar11 = uVar19 >> 1;
            sVar14 = sVar14 + 10;
            bVar1 = 0x1f < uVar19;
            uVar19 = uVar11;
          } while (bVar1);
        }
        uVar13 = (sVar14 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar11 & 7) * 2 + 0x20))
                 - 0x2b;
      }
      if (0 < *(int *)(lVar4 + 0x14)) {
        plVar26 = *(long **)(lVar4 + 0x20);
        plVar30 = plVar26 + (long)*(int *)(lVar4 + 0x14) * 7;
        uVar2 = uVar13;
        if (uVar13 < 0x5d) {
          uVar2 = uVar13 + 1;
        }
        uVar31 = 0x2b;
        if (-7 < (short)uVar13) {
          uVar31 = 0x2c;
        }
        do {
          if ((((((puVar25[1] & plVar26[5]) == 0) &&
                (*(int *)((long)plVar26 + 0x1c) == *(int *)(lVar21 + 0x48))) &&
               ((*(ushort *)((long)plVar26 + 0x14) & 0x82) != 0)) &&
              ((((*(byte *)(lVar21 + 0x44) >> 3 & 1) == 0 ||
                ((*(ushort *)((long)plVar26 + 0x14) >> 7 & 1) == 0)) ||
               ((*(uint *)(*plVar26 + 4) & 1) != 0)))) &&
             ((-1 < (int)*(uint *)(plVar26 + 4) &&
              (iVar7 = sqlite3IndexAffinityOk
                                 (*plVar26,*(undefined1 *)
                                            (*(long *)(*(long *)(lVar21 + 0x28) + 8) +
                                             (ulong)*(uint *)(plVar26 + 4) * 0x10 + 9)), iVar7 != 0)
              ))) {
            puVar25[4] = 0;
            *(undefined2 *)(puVar25 + 3) = 1;
            *(undefined4 *)((long)puVar25 + 0x2c) = 1;
            *(long **)puVar25[7] = plVar26;
            if ((*(char *)(lVar22 + 0x3f) == '\x02') ||
               (uVar10 = uVar13 + uVar5 + 0x1c, (*(byte *)(lVar22 + 0x31) >> 6 & 1) != 0)) {
              uVar10 = (uVar13 + uVar5) - 10;
            }
            *(undefined2 *)((long)puVar25 + 0x16) = 0x2b;
            *(ushort *)((long)puVar25 + 0x12) = uVar10 & ((short)uVar10 >> 0xf ^ 0xffffU);
            if ((short)uVar13 < 0x2b) {
              uVar10 = uVar31;
              if (0xb < (short)uVar13) {
                uVar10 = (byte)sqlite3LogEstAdd_x[(long)(short)(0x2b - uVar13) & 0xffffffff] + 0x2b;
              }
            }
            else {
              uVar10 = uVar2;
              if (uVar13 < 0x4b) {
                uVar10 = uVar13 + (byte)yy_reduce_ofst[(ulong)uVar13 + 0x31b];
              }
            }
            *(ushort *)((long)puVar25 + 0x14) = uVar10;
            uVar11 = plVar26[5];
            *(undefined4 *)(puVar25 + 5) = 0x4000;
            *puVar25 = uVar11 | param_2;
            iVar7 = whereLoopInsert(param_1,puVar25);
            if (iVar7 != 0) break;
          }
          else {
            iVar7 = 0;
          }
          plVar26 = plVar26 + 7;
        } while (plVar26 < plVar30);
        goto LAB_010cc750;
      }
    }
  }
  iVar7 = 0;
LAB_010cc750:
  if ((iVar7 != 0) || (puVar29 == (undefined8 *)0x0)) {
    return;
  }
  cVar33 = '\x01';
LAB_010cc774:
  if (puVar29[9] == 0) {
LAB_010cc794:
    if ((*(ushort *)((long)puVar29 + 99) >> 8 & 1) != 0) {
      iVar7 = 0;
      goto LAB_010ccc20;
    }
    puVar12 = (ushort *)puVar29[2];
    *(undefined1 *)((long)puVar25 + 0x11) = 0;
    uVar5 = *puVar12;
    *(undefined4 *)((long)puVar25 + 0x2c) = 0;
    *(undefined2 *)((long)puVar25 + 0x12) = 0;
    *puVar25 = param_2;
    puVar25[4] = (ulong)puVar29;
    *(ulong *)((long)puVar25 + 0x16) = (ulong)uVar5;
    if ((((*(ushort *)((long)puVar29 + 99) >> 2 & 1) == 0) &&
        (piVar16 = *(int **)(*param_1 + 0x10), piVar16 != (int *)0x0)) &&
       (iVar7 = *piVar16, 0 < iVar7)) {
      iVar8 = *(int *)(lVar21 + 0x48);
      lVar24 = 0;
LAB_010cc9b8:
      for (pcVar28 = *(char **)(piVar16 + lVar24 * 6 + 2); pcVar28 != (char *)0x0;
          pcVar28 = *(char **)(pcVar28 + 0x10)) {
        while( true ) {
          if ((*(uint *)(pcVar28 + 4) & 0x41000) == 0) {
            if ((*pcVar28 != -0x5a) || (*(int *)(pcVar28 + 0x2c) != iVar8)) {
              lVar27 = puVar29[10];
              if ((lVar27 == 0) || (uVar13 = *(ushort *)((long)puVar29 + 0x5e), uVar13 == 0))
              goto LAB_010cc9ac;
              uVar11 = 0;
              goto LAB_010cca6c;
            }
            if (*(short *)(pcVar28 + 0x30) < 0) goto LAB_010ccb10;
            uVar11 = (ulong)*(ushort *)((long)puVar29 + 0x5e);
            if (uVar11 == 0) goto LAB_010cc9ac;
            psVar20 = (short *)puVar29[1];
            goto LAB_010cca2c;
          }
          if ((*(uint *)(pcVar28 + 4) >> 0x12 & 1) == 0) break;
          pcVar28 = *(char **)(*(long *)(pcVar28 + 0x20) + 8);
          if (pcVar28 == (char *)0x0) goto LAB_010cc9ac;
        }
      }
      goto LAB_010cc9ac;
    }
    bVar1 = true;
    goto LAB_010cc80c;
  }
  iVar8 = whereUsablePartialIndex
                    (*(undefined4 *)(lVar21 + 0x48),*(byte *)(lVar21 + 0x44) >> 5 & 1,lVar4);
  iVar7 = 0;
  if (iVar8 != 0) goto LAB_010cc794;
  goto LAB_010ccc20;
  while( true ) {
    uVar11 = uVar11 - 1;
    psVar20 = psVar20 + 1;
    if (uVar11 == 0) break;
LAB_010cca2c:
    if (*psVar20 == *(short *)(pcVar28 + 0x30)) goto LAB_010ccb10;
  }
  goto LAB_010cc9ac;
  while (uVar11 = uVar11 + 1, uVar11 < uVar13) {
LAB_010cca6c:
    if (*(short *)(puVar29[1] + uVar11 * 2) == -2) {
      lVar32 = *(long *)(lVar27 + 8 + uVar11 * 0x18);
      pcVar9 = pcVar28;
      do {
        while( true ) {
          if ((*(uint *)(pcVar9 + 4) & 0x41000) == 0) goto joined_r0x010ccabc;
          if ((*(uint *)(pcVar9 + 4) >> 0x12 & 1) == 0) break;
          pcVar9 = *(char **)(*(long *)(pcVar9 + 0x20) + 8);
          if (pcVar9 == (char *)0x0) goto joined_r0x010ccabc;
        }
        pcVar9 = *(char **)(pcVar9 + 0x10);
      } while (pcVar9 != (char *)0x0);
joined_r0x010ccabc:
      for (; lVar32 != 0; lVar32 = *(long *)(lVar32 + 0x10)) {
        while( true ) {
          if ((*(uint *)(lVar32 + 4) & 0x41000) == 0) goto LAB_010ccaf0;
          if ((*(uint *)(lVar32 + 4) >> 0x12 & 1) == 0) break;
          lVar32 = *(long *)(*(long *)(lVar32 + 0x20) + 8);
          if (lVar32 == 0) goto LAB_010ccaf0;
        }
      }
LAB_010ccaf0:
      iVar7 = sqlite3ExprCompare(0,pcVar9,lVar32,iVar8);
      if (iVar7 == 0) goto LAB_010ccb10;
      uVar13 = *(ushort *)((long)puVar29 + 0x5e);
    }
  }
  iVar7 = *piVar16;
LAB_010cc9ac:
  lVar24 = lVar24 + 1;
  if (iVar7 <= lVar24) goto LAB_010ccb18;
  goto LAB_010cc9b8;
LAB_010ccb10:
  bVar1 = false;
  goto LAB_010cc80c;
LAB_010ccb18:
  bVar1 = true;
LAB_010cc80c:
  if (((*(ushort *)((long)puVar29 + 99) ^ 0xffff) & 3) == 0) {
    *(undefined4 *)(puVar25 + 5) = 0x100;
    cVar17 = '\0';
    if (!bVar1) {
      cVar17 = cVar33;
    }
    *(char *)((long)puVar25 + 0x11) = cVar17;
    *(ushort *)((long)puVar25 + 0x14) = uVar5 + 0x10;
  }
  else {
    if ((*(ushort *)((long)puVar29 + 99) >> 5 & 1) == 0) {
      bVar6 = (puVar29[0xd] & *(ulong *)(lVar21 + 0x60)) == 0;
      uVar18 = 0x240;
      if (!bVar6) {
        uVar18 = 0x200;
      }
    }
    else {
      bVar6 = true;
      uVar18 = 0x240;
    }
    *(undefined4 *)(puVar25 + 5) = uVar18;
    cVar17 = cVar33;
    if (bVar1) {
      if ((((-1 < *(char *)(lVar22 + 0x30)) && (puVar29[9] == 0)) &&
          ((*(ushort *)(lVar21 + 0x45) >> 1 & 1) == 0)) &&
         ((((!bVar6 || ((*(ushort *)((long)puVar29 + 99) >> 2 & 1) != 0)) ||
           ((*(short *)(lVar22 + 0x3c) <= *(short *)((long)puVar29 + 0x5c) ||
            (((*(ushort *)((long)puVar3 + 0x3c) >> 2 & 1) != 0 || (DAT_0111854f == '\0')))))) ||
          ((*(byte *)(*(long *)*puVar3 + 0x5c) >> 5 & 1) != 0)))) goto LAB_010ccbf0;
      cVar17 = '\0';
    }
    sVar14 = *(short *)((long)puVar29 + 0x5c);
    sVar23 = *(short *)(lVar22 + 0x3c);
    *(char *)((long)puVar25 + 0x11) = cVar17;
    sVar15 = 0;
    if (sVar23 != 0) {
      sVar15 = (short)((sVar14 * 0xf) / (int)sVar23);
    }
    sVar14 = uVar5 + sVar15 + 1;
    *(short *)((long)puVar25 + 0x14) = sVar14;
    if (!bVar6) {
      iVar7 = uVar5 + 0x10;
      sVar23 = (short)iVar7;
      if (0 < *(int *)((long)puVar3 + 0x7c)) {
        uVar18 = *(undefined4 *)(lVar21 + 0x48);
        lVar27 = 0;
        lVar24 = 0;
        do {
          sVar23 = (short)iVar7;
          lVar32 = puVar3[0x11];
          local_a0 = 0;
          uStack_88 = 0;
          uStack_90 = 0;
          pcStack_98 = exprIdxCover;
          ppuStack_78 = &local_b0;
          local_80 = 0;
          local_b0 = puVar29;
          local_a8 = uVar18;
          if (*(long *)(lVar32 + lVar27) != 0) {
            walkExpr(&local_a0);
            if (local_80._4_2_ != 0) break;
          }
          lVar32 = lVar32 + lVar27;
          iVar8 = (int)*(short *)(lVar32 + 0x10);
          if ((0 < iVar8) && (iVar8 = -0x14, (*(ushort *)(lVar32 + 0x14) & 0x82) == 0)) {
            iVar8 = -1;
          }
          lVar24 = lVar24 + 1;
          iVar7 = iVar8 + iVar7;
          sVar23 = (short)iVar7;
          lVar27 = lVar27 + 0x38;
        } while (lVar24 < *(int *)((long)puVar3 + 0x7c));
        sVar14 = *(short *)((long)puVar25 + 0x14);
      }
      iVar7 = (int)sVar14;
      iVar8 = (int)sVar23;
      if (iVar7 < iVar8) {
        sVar15 = sVar23;
        if (iVar8 <= iVar7 + 0x31) {
          if (iVar7 + 0x1f < iVar8) {
            sVar15 = sVar23 + 1;
          }
          else {
            sVar15 = sVar23 + (ushort)(byte)sqlite3LogEstAdd_x[(long)sVar23 - (long)sVar14];
          }
        }
      }
      else {
        sVar15 = sVar14;
        if (iVar7 <= iVar8 + 0x31) {
          if (iVar8 + 0x1f < iVar7) {
            sVar15 = sVar14 + 1;
          }
          else {
            sVar15 = sVar14 + (ushort)(byte)sqlite3LogEstAdd_x[(long)sVar14 - (long)sVar23];
          }
        }
      }
      *(short *)((long)puVar25 + 0x14) = sVar15;
    }
  }
  whereLoopOutputAdjust(lVar4,puVar25,uVar5);
  iVar7 = whereLoopInsert(param_1,puVar25);
  *(ushort *)((long)puVar25 + 0x16) = uVar5;
  if (iVar7 != 0) {
    return;
  }
LAB_010ccbf0:
  *(undefined1 *)(param_1 + 5) = 0;
  iVar7 = whereLoopAddBtreeIndex(param_1,lVar21 + 8,puVar29,0);
  if ((char)param_1[5] == '\x01') {
    *(uint *)(lVar22 + 0x30) = *(uint *)(lVar22 + 0x30) | 0x100;
  }
LAB_010ccc20:
  if ((*(ushort *)(lVar21 + 0x45) >> 1 & 1) != 0) {
    return;
  }
  if (iVar7 != 0) {
    return;
  }
  puVar29 = (undefined8 *)puVar29[5];
  cVar33 = cVar33 + '\x01';
  if (puVar29 == (undefined8 *)0x0) {
    return;
  }
  goto LAB_010cc774;
}

