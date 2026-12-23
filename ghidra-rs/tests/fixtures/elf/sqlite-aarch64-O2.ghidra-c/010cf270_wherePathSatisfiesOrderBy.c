
ulong wherePathSatisfiesOrderBy
                (undefined8 *param_1,ushort *param_2,long param_3,uint param_4,ushort param_5,
                long param_6,ulong *param_7)

{
  code *pcVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  int iVar5;
  byte bVar6;
  byte bVar7;
  ushort uVar8;
  ushort uVar9;
  short sVar10;
  bool bVar11;
  bool bVar12;
  bool bVar13;
  bool bVar14;
  int iVar15;
  undefined8 *puVar16;
  undefined8 *puVar17;
  undefined8 *puVar18;
  ulong uVar19;
  uint uVar20;
  long lVar21;
  ulong uVar22;
  byte *pbVar23;
  uint uVar24;
  uint uVar25;
  byte *pbVar26;
  ulong uVar27;
  long lVar28;
  long *plVar29;
  long lVar30;
  long lVar31;
  ulong uVar32;
  ulong uVar33;
  ulong uVar34;
  char *pcVar35;
  ulong uVar36;
  ushort *puVar37;
  uint uVar38;
  long lVar39;
  long *plVar40;
  ulong uVar41;
  ulong local_178;
  ulong local_110;
  code *local_d8;
  code *local_d0;
  code *local_c8;
  undefined8 uStack_c0;
  undefined1 local_b8;
  undefined2 local_b7;
  uint local_b4;
  undefined4 local_b0;
  int local_ac;
  short local_80;
  
  if ((param_5 == 0) || ((*(byte *)(*(long *)*param_1 + 0x5c) >> 6 & 1) == 0)) {
    uVar8 = *param_2;
    uVar32 = (ulong)uVar8;
    if (uVar8 < 0x40) {
      uVar22 = ~(-1L << (uVar32 & 0x3f));
      uVar24 = 0x182;
      if ((param_4 & 0x803) != 0) {
        uVar24 = 0x183;
      }
      if (uVar8 != 0) {
        uVar3 = param_4 & 0xffff;
        uVar34 = 0;
        uVar27 = 0;
        uVar41 = 0;
        lVar28 = 0;
        pcVar1 = (code *)(param_1 + 0xd);
        local_110 = 0;
LAB_010cf368:
        if (uVar34 != 0) {
          uVar27 = *(ulong *)(lVar28 + 8) | uVar27;
        }
        lVar28 = param_6;
        if ((uVar34 < param_5) &&
           (lVar28 = *(long *)(*(long *)(param_3 + 0x18) + uVar34 * 8), (uVar3 >> 0xb & 1) != 0))
        goto LAB_010cfb1c;
        if ((*(byte *)(lVar28 + 0x29) >> 2 & 1) == 0) {
          if ((uVar3 >> 7 & 1) != 0) {
            *(undefined2 *)(lVar28 + 0x1e) = 0;
          }
          uVar33 = 0;
          iVar5 = *(int *)(param_1[1] + (ulong)*(byte *)(lVar28 + 0x10) * 0x70 + 0x48);
LAB_010cf3f0:
          uVar36 = 1L << (uVar33 & 0x3f);
          if ((uVar36 & uVar41) == 0) {
            pcVar35 = *(char **)(param_2 + uVar33 * 0xc + 4);
            while( true ) {
              if (pcVar35 == (char *)0x0) break;
              while( true ) {
                if ((*(uint *)(pcVar35 + 4) & 0x41000) == 0) {
                  if (*pcVar35 != -0x58) {
                    if (*pcVar35 != -0x5a) goto LAB_010cf3e4;
                  }
                  if (*(int *)(pcVar35 + 0x2c) != iVar5) goto LAB_010cf3e4;
                  local_c8 = (code *)0x0;
                  uStack_c0 = 0;
                  local_b8 = 0;
                  local_b0 = 0;
                  local_b7 = 0x101;
                  local_d8 = pcVar1;
                  local_d0 = pcVar1;
                  local_b4 = uVar24;
                  local_ac = iVar5;
                  if (*(short *)(pcVar35 + 0x30) == -2) goto LAB_010cf3e4;
                  local_80 = *(short *)(pcVar35 + 0x30);
                  puVar18 = (undefined8 *)whereScanNext(&local_d8);
                  if (puVar18 == (undefined8 *)0x0) goto LAB_010cf3e4;
                  puVar17 = (undefined8 *)0x0;
                  goto LAB_010cf4c8;
                }
                if ((*(uint *)(pcVar35 + 4) >> 0x12 & 1) == 0) break;
                pcVar35 = *(char **)(*(long *)(pcVar35 + 0x20) + 8);
                if (pcVar35 == (char *)0x0) goto LAB_010cf3e4;
              }
              pcVar35 = *(char **)(pcVar35 + 0x10);
            }
          }
          goto LAB_010cf3e4;
        }
        uVar34 = uVar22;
        if (*(char *)(lVar28 + 0x1d) == '\0' || (param_4 & 0x80) != 0) {
          uVar34 = uVar41;
        }
        uVar41 = uVar34;
        goto LAB_010cfb64;
      }
      uVar41 = 0;
LAB_010cfb64:
      if (uVar41 != uVar22) {
        uVar32 = 0xff;
      }
      goto LAB_010cf2c8;
    }
  }
LAB_010cf2c4:
  uVar32 = 0;
  goto LAB_010cf2c8;
LAB_010cf4c8:
  do {
    puVar16 = puVar18;
    if ((puVar16[5] & ~uVar27) == 0) {
      if ((puVar16[5] == 0) && (uVar8 = *(ushort *)((long)puVar16 + 0x14), (uVar8 & 0x82) != 0))
      goto LAB_010cf534;
      if (puVar17 != (undefined8 *)0x0) {
        puVar16 = puVar17;
      }
      puVar17 = puVar16;
    }
    puVar16 = puVar17;
    puVar18 = (undefined8 *)whereScanNext(&local_d8);
    puVar17 = puVar16;
  } while (puVar18 != (undefined8 *)0x0);
  if (puVar16 != (undefined8 *)0x0) {
    uVar8 = *(ushort *)((long)puVar16 + 0x14);
    if (uVar8 == 1) {
      uVar19 = (ulong)*(ushort *)(lVar28 + 0x2c);
      if (uVar19 != 0) {
        puVar18 = *(undefined8 **)(lVar28 + 0x38);
        do {
          if (puVar16 == (undefined8 *)*puVar18) goto LAB_010cf534;
          uVar19 = uVar19 - 1;
          puVar18 = puVar18 + 1;
        } while (uVar19 != 0);
      }
    }
    else {
LAB_010cf534:
      if (((uVar8 & 0x82) == 0) || (*(short *)(pcVar35 + 0x30) < 0)) {
LAB_010cf5c8:
        uVar41 = uVar36 | uVar41;
      }
      else {
        plVar40 = (long *)*param_1;
        puVar18 = (undefined8 *)
                  sqlite3ExprCollSeq(plVar40,*(undefined8 *)(param_2 + uVar33 * 0xc + 4));
        if (puVar18 == (undefined8 *)0x0) {
          puVar18 = *(undefined8 **)(*plVar40 + 0x10);
        }
        puVar17 = (undefined8 *)sqlite3ExprCompareCollSeq(plVar40,*puVar16);
        if (puVar17 != (undefined8 *)0x0) {
          pbVar23 = (byte *)*puVar18;
          pbVar26 = (byte *)*puVar17;
          do {
            bVar6 = *pbVar23;
            if (bVar6 == *pbVar26) {
              if (bVar6 == 0) goto LAB_010cf5c8;
            }
            else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar26]) break;
            pbVar23 = pbVar23 + 1;
            pbVar26 = pbVar26 + 1;
          } while( true );
        }
      }
    }
  }
LAB_010cf3e4:
  uVar33 = uVar33 + 1;
  if (uVar33 == uVar32) goto LAB_010cf5d0;
  goto LAB_010cf3f0;
LAB_010cf5d0:
  uVar38 = *(uint *)(lVar28 + 0x28);
  if ((uVar38 >> 0xc & 1) != 0) {
LAB_010cfa64:
    uVar33 = 0;
    local_110 = *(ulong *)(lVar28 + 8) | local_110;
    puVar37 = param_2 + 4;
    do {
      uVar36 = 1L << (uVar33 & 0x3f);
      if ((uVar36 & uVar41) == 0) {
        lVar39 = *(long *)puVar37;
        if (lVar39 == 0) {
LAB_010cfa8c:
          uVar19 = 0;
        }
        else {
          uVar19 = sqlite3WhereExprUsageNN(param_1 + 0x4a,lVar39);
          if (uVar19 == 0) {
            local_b4 = CONCAT22(local_b4._2_2_,1);
            local_d0 = exprNodeIsConstant;
            local_c8 = sqlite3SelectWalkFail;
            local_b0 = 0;
            walkExpr(&local_d8,lVar39);
            if ((short)local_b4 == 0) goto LAB_010cfa9c;
            goto LAB_010cfa8c;
          }
        }
        if ((uVar19 & ~local_110) != 0) {
          uVar36 = 0;
        }
        uVar41 = uVar36 | uVar41;
      }
LAB_010cfa9c:
      uVar33 = uVar33 + 1;
      puVar37 = puVar37 + 0xc;
    } while (uVar32 != uVar33);
LAB_010cfb1c:
    if ((uVar22 <= uVar41) || (bVar14 = param_5 <= uVar34, uVar34 = uVar34 + 1, bVar14))
    goto LAB_010cfb64;
    goto LAB_010cf368;
  }
  if ((uVar38 >> 8 & 1) == 0) {
    lVar39 = *(long *)(lVar28 + 0x20);
    if ((lVar39 == 0) || ((*(ushort *)(lVar39 + 99) >> 2 & 1) != 0)) goto LAB_010cf2c4;
    local_178 = (ulong)*(ushort *)(lVar39 + 0x60);
    bVar14 = (uVar38 & 0x8000) == 0 && *(char *)(lVar39 + 0x62) != '\0';
    if (local_178 == 0) {
      bVar6 = 0;
      bVar13 = bVar14;
LAB_010cfa54:
      if (!(bool)(bVar6 | bVar13)) {
        if (uVar41 == uVar22) goto LAB_010cf2c8;
        goto LAB_010cfb88;
      }
      goto LAB_010cfa64;
    }
    uVar38 = (uint)*(ushort *)(lVar39 + 0x5e);
  }
  else {
    uVar38 = 0;
    lVar39 = 0;
    bVar14 = true;
    local_178 = 1;
  }
  lVar30 = 0;
  uVar33 = 0;
  lVar31 = 8;
  bVar4 = 0;
  bVar12 = false;
  bVar6 = 0;
LAB_010cf644:
  uVar8 = *(ushort *)(lVar28 + 0x18);
  if ((uVar33 < uVar8) && (*(ushort *)(lVar28 + 0x2e) <= uVar33)) {
    plVar40 = *(long **)(*(long *)(lVar28 + 0x38) + uVar33 * 8);
    uVar9 = *(ushort *)((long)plVar40 + 0x14);
    if ((uVar24 & uVar9) == 0) {
      if ((uVar9 & 1) == 0) goto LAB_010cf65c;
      lVar21 = lVar30 + (ulong)(uVar8 - 1);
      puVar18 = (undefined8 *)(*(long *)(lVar28 + 0x38) + lVar31);
      do {
        bVar13 = lVar21 != 0;
        lVar21 = lVar21 + -1;
        if (!bVar13) goto LAB_010cf660;
        plVar29 = (long *)*puVar18;
        bVar11 = false;
        puVar18 = puVar18 + 1;
      } while (*plVar29 != *plVar40);
      goto LAB_010cf664;
    }
    if ((uVar9 & 0x180) != 0) {
      bVar14 = false;
    }
    goto LAB_010cfa24;
  }
LAB_010cf65c:
  bVar13 = false;
LAB_010cf660:
  bVar11 = true;
LAB_010cf664:
  if (lVar39 == 0) {
    bVar14 = !bVar14;
    bVar2 = 0;
    uVar20 = 0xffffffff;
LAB_010cf708:
    bVar14 = !bVar14;
  }
  else {
    sVar10 = *(short *)(*(long *)(lVar39 + 8) + uVar33 * 2);
    if (sVar10 == *(short *)(*(long *)(lVar39 + 0x18) + 0x34)) {
      sVar10 = -1;
    }
    uVar20 = (uint)sVar10;
    bVar2 = *(byte *)(*(long *)(lVar39 + 0x38) + uVar33) & 1;
    if (bVar14) {
      if ((int)uVar20 < 0) {
        bVar14 = uVar20 == 0xfffffffe;
      }
      else {
        if (uVar33 < uVar8) {
          bVar14 = true;
          goto LAB_010cf710;
        }
        bVar14 = (*(byte *)(*(long *)(*(long *)(lVar39 + 0x18) + 8) + (ulong)uVar20 * 0x10 + 8) &
                 0xf) == 0;
      }
      goto LAB_010cf708;
    }
    bVar14 = false;
  }
LAB_010cf710:
  if (!bVar13) {
    uVar36 = 0;
LAB_010cf720:
    if ((uVar41 >> (uVar36 & 0x3f) & 1) == 0) {
      for (pcVar35 = *(char **)(param_2 + uVar36 * 0xc + 4); pcVar35 != (char *)0x0;
          pcVar35 = *(char **)(pcVar35 + 0x10)) {
        while( true ) {
          if ((*(uint *)(pcVar35 + 4) & 0x41000) == 0) {
            bVar13 = false;
            if ((param_4 & 0xc0) != 0) {
              bVar13 = bVar11;
            }
            bVar11 = bVar13;
            if ((int)uVar20 < -1) {
              lVar21 = *(long *)(*(long *)(lVar39 + 0x50) + uVar33 * 0x18 + 8);
              goto LAB_010cf884;
            }
            if ((((*pcVar35 != -0x58) && (*pcVar35 != -0x5a)) || (*(int *)(pcVar35 + 0x2c) != iVar5)
                ) || (uVar20 != (int)*(short *)(pcVar35 + 0x30))) goto LAB_010cf728;
            goto LAB_010cf7cc;
          }
          if ((*(uint *)(pcVar35 + 4) >> 0x12 & 1) == 0) break;
          pcVar35 = *(char **)(*(long *)(pcVar35 + 0x20) + 8);
          if (pcVar35 == (char *)0x0) goto LAB_010cf728;
        }
      }
    }
    goto LAB_010cf728;
  }
  goto LAB_010cfa40;
  while( true ) {
    if ((*(uint *)(pcVar35 + 4) >> 0x12 & 1) == 0) {
      pcVar35 = *(char **)(pcVar35 + 0x10);
    }
    else {
      pcVar35 = *(char **)(*(long *)(pcVar35 + 0x20) + 8);
    }
    if (pcVar35 == (char *)0x0) break;
LAB_010cf884:
    if ((*(uint *)(pcVar35 + 4) & 0x41000) == 0) break;
  }
  for (; lVar21 != 0; lVar21 = *(long *)(lVar21 + 0x10)) {
    while( true ) {
      if ((*(uint *)(lVar21 + 4) & 0x41000) == 0) goto LAB_010cf8d8;
      if ((*(uint *)(lVar21 + 4) >> 0x12 & 1) == 0) break;
      lVar21 = *(long *)(*(long *)(lVar21 + 0x20) + 8);
      if (lVar21 == 0) goto LAB_010cf8d8;
    }
  }
LAB_010cf8d8:
  iVar15 = sqlite3ExprCompare(0,pcVar35,lVar21,iVar5);
  if (iVar15 != 0) {
LAB_010cf728:
    if (!bVar11) goto LAB_010cfa40;
    uVar36 = uVar36 + 1;
    bVar11 = true;
    if (uVar32 <= uVar36) goto LAB_010cfa40;
    goto LAB_010cf720;
  }
LAB_010cf7cc:
  if (uVar20 != 0xffffffff) {
    plVar40 = (long *)*param_1;
    puVar18 = (undefined8 *)sqlite3ExprCollSeq(plVar40,*(undefined8 *)(param_2 + uVar36 * 0xc + 4));
    if (puVar18 == (undefined8 *)0x0) {
      puVar18 = *(undefined8 **)(*plVar40 + 0x10);
    }
    pbVar23 = (byte *)*puVar18;
    pbVar26 = *(byte **)(*(long *)(lVar39 + 0x40) + uVar33 * 8);
    do {
      bVar7 = *pbVar23;
      if (bVar7 == *pbVar26) {
        if (bVar7 == 0) break;
      }
      else if (sqlite3UpperToLower[bVar7] != sqlite3UpperToLower[*pbVar26]) goto LAB_010cf728;
      pbVar23 = pbVar23 + 1;
      pbVar26 = pbVar26 + 1;
    } while( true );
  }
  if ((uVar3 >> 7 & 1) != 0) {
    *(short *)(lVar28 + 0x1e) = (short)uVar33 + 1;
  }
  if ((uVar3 >> 6 & 1) == 0) {
    if (bVar12) {
      uVar25 = (uint)(byte)param_2[(uVar36 & 0xffffffff) * 0xc + 0xc];
      if ((bVar2 ^ bVar4) != ((byte)param_2[(uVar36 & 0xffffffff) * 0xc + 0xc] & 1))
      goto LAB_010cfa40;
    }
    else {
      uVar25 = (uint)(byte)param_2[(uVar36 & 0xffffffff) * 0xc + 0xc];
      bVar7 = (byte)param_2[(uVar36 & 0xffffffff) * 0xc + 0xc] & 1;
      bVar4 = bVar7 ^ bVar2;
      if (bVar7 != bVar2) {
        *param_7 = *param_7 | 1L << (uVar34 & 0x3f);
      }
    }
    bVar12 = true;
  }
  else {
    uVar25 = (uint)(byte)param_2[(uVar36 & 0xffffffff) * 0xc + 0xc];
  }
  if ((uVar25 >> 1 & 1) != 0) {
    if (uVar33 != *(ushort *)(lVar28 + 0x18)) {
LAB_010cfa40:
      bVar13 = false;
      if (uVar38 <= (uint)uVar33 && uVar33 != 0) {
        bVar13 = bVar14;
      }
      goto LAB_010cfa54;
    }
    *(uint *)(lVar28 + 0x28) = *(uint *)(lVar28 + 0x28) | 0x80000;
  }
  if (uVar20 == 0xffffffff) {
    bVar6 = 1;
  }
  uVar41 = 1L << (uVar36 & 0x3f) | uVar41;
LAB_010cfa24:
  uVar33 = uVar33 + 1;
  lVar30 = lVar30 + -1;
  lVar31 = lVar31 + 8;
  bVar13 = bVar14;
  if (uVar33 == local_178) goto LAB_010cfa54;
  goto LAB_010cf644;
  while (uVar32 = uVar32 - 1, (-1L << (uVar32 & 0x3f) | uVar41) != 0xffffffffffffffff) {
LAB_010cfb88:
    if ((long)uVar32 < 2) goto LAB_010cf2c4;
  }
LAB_010cf2c8:
  return uVar32 & 0xffffffff;
}

