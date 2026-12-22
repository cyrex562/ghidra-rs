
uint wherePathSatisfiesOrderBy
               (undefined8 *param_1,uint *param_2,long param_3,uint param_4,ushort param_5,
               long param_6,ulong *param_7)

{
  byte bVar1;
  ushort uVar2;
  ushort uVar3;
  short sVar4;
  int iVar5;
  long lVar6;
  bool bVar7;
  short sVar8;
  bool bVar9;
  bool bVar10;
  int iVar11;
  uint uVar12;
  long lVar13;
  ulong uVar14;
  ulong uVar15;
  long *plVar16;
  long *plVar17;
  long *plVar18;
  long lVar19;
  byte bVar20;
  uint uVar21;
  char *pcVar22;
  undefined8 *puVar23;
  char *pcVar24;
  long lVar25;
  byte bVar26;
  ulong uVar27;
  int iVar28;
  ulong uVar29;
  char *pcVar30;
  ushort uVar31;
  long lVar32;
  uint uVar33;
  ushort uVar34;
  ulong uVar35;
  uint *puVar36;
  uint uVar37;
  long in_FS_OFFSET;
  bool bVar38;
  bool bVar39;
  bool bVar40;
  ulong local_e0;
  ushort local_d0;
  bool local_cd;
  ulong local_b0;
  byte local_91;
  byte local_88;
  undefined1 local_78 [8];
  code *local_70;
  code *pcStack_68;
  short local_54;
  undefined4 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (((param_5 == 0) || ((*(byte *)(*(long *)*param_1 + 0x5c) & 0x40) == 0)) &&
     (uVar21 = *param_2, (ushort)uVar21 < 0x40)) {
    uVar33 = uVar21 & 0xffff;
    lVar13 = 1L << ((byte)uVar21 & 0x3f);
    uVar31 = ((param_4 & 0x803) != 0) + 0x182;
    uVar14 = lVar13 - 1;
    if (lVar13 != 1) {
      bVar38 = uVar33 != 0;
      bVar39 = (param_4 & 0xc0) != 0;
      lVar13 = 0;
      uVar29 = 0;
      uVar27 = 0;
      local_e0 = 0;
      local_b0 = 0;
LAB_0044003a:
      if (uVar29 != 0) {
        local_e0 = local_e0 | *(ulong *)(lVar13 + 8);
      }
      if ((int)uVar29 < (int)(uint)param_5) {
        lVar13 = *(long *)(*(long *)(param_3 + 0x18) + uVar29 * 8);
        if ((param_4 & 0x800) == 0) {
          uVar37 = *(uint *)(lVar13 + 0x28);
          goto joined_r0x00440071;
        }
        goto LAB_00440020;
      }
      uVar37 = *(uint *)(param_6 + 0x28);
      lVar13 = param_6;
joined_r0x00440071:
      if ((uVar37 & 0x400) == 0) {
        if ((param_4 & 0x80) != 0) {
          *(undefined2 *)(lVar13 + 0x1e) = 0;
        }
        iVar5 = *(int *)((ulong)*(byte *)(lVar13 + 0x10) * 0x70 + param_1[1] + 0x48);
        if (uVar33 != 0) {
          uVar37 = 0;
          puVar36 = param_2 + 2;
LAB_004400d0:
          uVar35 = uVar27 >> ((byte)uVar37 & 0x3f);
          uVar15 = (ulong)((uint)uVar35 & 1);
          if ((uVar35 & 1) == 0) {
            pcVar22 = *(char **)puVar36;
joined_r0x004400e5:
            if (pcVar22 != (char *)0x0) {
              do {
                if ((*(uint *)(pcVar22 + 4) & 0x41000) == 0) {
                  if ((((*pcVar22 + 0x5aU & 0xfd) != 0) || (*(int *)(pcVar22 + 0x2c) != iVar5)) ||
                     (plVar16 = (long *)sqlite3WhereFindTerm
                                                  (param_1 + 0xd,iVar5,
                                                   (int)*(short *)(pcVar22 + 0x30),~local_e0,uVar31,
                                                   0), plVar16 == (long *)0x0)) break;
                  if (*(ushort *)((long)plVar16 + 0x14) == 1) {
                    uVar34 = *(ushort *)(lVar13 + 0x2c);
                    if (uVar34 == 0) break;
                    puVar23 = *(undefined8 **)(lVar13 + 0x38);
                    uVar12 = 0;
                    goto LAB_00440a9f;
                  }
                  if (((*(ushort *)((long)plVar16 + 0x14) & 0x82) == 0) ||
                     (*(short *)(pcVar22 + 0x30) < 0)) goto LAB_00440304;
                  plVar17 = (long *)*param_1;
                  plVar18 = (long *)sqlite3ExprCollSeq(plVar17,*(undefined8 *)puVar36);
                  if (plVar18 == (long *)0x0) {
                    plVar18 = *(long **)(*plVar17 + 0x10);
                    lVar19 = *plVar16;
                    if ((*(byte *)(lVar19 + 5) & 2) == 0) goto LAB_00440966;
LAB_00440a47:
                    plVar16 = (long *)sqlite3BinaryCompareCollSeq
                                                (plVar17,*(undefined8 *)(lVar19 + 0x18),
                                                 *(undefined8 *)(lVar19 + 0x10));
                  }
                  else {
                    lVar19 = *plVar16;
                    if ((*(byte *)(lVar19 + 5) & 2) != 0) goto LAB_00440a47;
LAB_00440966:
                    plVar16 = (long *)sqlite3BinaryCompareCollSeq
                                                (plVar17,*(undefined8 *)(lVar19 + 0x10),
                                                 *(undefined8 *)(lVar19 + 0x18));
                  }
                  if (plVar16 == (long *)0x0) break;
                  goto LAB_004409b1;
                }
                if ((*(uint *)(pcVar22 + 4) & 0x40000) != 0) goto LAB_004400f0;
                pcVar22 = *(char **)(pcVar22 + 0x10);
                if (pcVar22 == (char *)0x0) break;
              } while( true );
            }
          }
          goto joined_r0x0044031d;
        }
        if ((uVar37 & 0x1000) != 0) {
          local_b0 = local_b0 | *(ulong *)(lVar13 + 8);
          goto LAB_00440020;
        }
        goto LAB_004403a0;
      }
      if ((*(char *)(lVar13 + 0x1d) != '\0') && ((param_4 & 0x80) == 0)) goto LAB_0044025c;
LAB_00440ae3:
      uVar21 = 0xffffffff;
    }
    goto LAB_0044025c;
  }
  goto LAB_0044025a;
  while( true ) {
    uVar12 = uVar12 + 1;
    puVar23 = puVar23 + 1;
    if (uVar12 == uVar34) break;
LAB_00440a9f:
    if ((long *)*puVar23 == plVar16) {
      if ((int)uVar12 < (int)(uint)uVar34) goto LAB_00440304;
      break;
    }
  }
joined_r0x0044031d:
  puVar36 = puVar36 + 6;
  uVar37 = uVar37 + 1;
  if (uVar37 == uVar33) goto LAB_0044012d;
  goto LAB_004400d0;
LAB_004409b1:
  bVar26 = *(byte *)(*plVar18 + uVar15);
  if (bVar26 == *(byte *)(*plVar16 + uVar15)) {
    if (bVar26 == 0) goto LAB_00440304;
  }
  else if (sqlite3UpperToLower[bVar26] != sqlite3UpperToLower[*(byte *)(*plVar16 + uVar15)])
  goto joined_r0x0044031d;
  uVar15 = uVar15 + 1;
  goto LAB_004409b1;
LAB_00440304:
  uVar27 = uVar27 | 1L << ((byte)uVar37 & 0x3f);
  goto joined_r0x0044031d;
LAB_004400f0:
  pcVar22 = *(char **)(*(long *)(pcVar22 + 0x20) + 8);
  goto joined_r0x004400e5;
LAB_0044012d:
  uVar37 = *(uint *)(lVar13 + 0x28);
  if ((uVar37 & 0x1000) == 0) {
LAB_004403a0:
    if ((uVar37 & 0x100) == 0) {
      lVar19 = *(long *)(lVar13 + 0x20);
      if ((lVar19 == 0) || ((*(byte *)(lVar19 + 99) & 4) != 0)) goto LAB_0044025a;
      local_d0 = *(ushort *)(lVar19 + 0x60);
      uVar34 = *(ushort *)(lVar19 + 0x5e);
      if (*(char *)(lVar19 + 0x62) == '\0') {
        bVar40 = false;
        if (local_d0 == 0) goto LAB_0044023c;
        goto LAB_004403ea;
      }
      bVar40 = (bool)((byte)(uVar37 >> 0xf) & 1 ^ 1);
      local_cd = bVar40;
      if (local_d0 != 0) goto LAB_004403ea;
    }
    else {
      bVar40 = true;
      lVar19 = 0;
      uVar34 = 0;
      local_d0 = 1;
LAB_004403ea:
      lVar32 = 0;
      local_cd = false;
      local_91 = 0;
      bVar10 = false;
      do {
        uVar2 = *(ushort *)(lVar13 + 0x18);
        uVar37 = (uint)lVar32;
        bVar7 = bVar38;
        if (((int)(uint)uVar2 <= (int)uVar37) ||
           ((int)uVar37 < (int)(uint)*(ushort *)(lVar13 + 0x2e))) {
joined_r0x004404d0:
          if (lVar19 == 0) {
            bVar26 = 0;
            sVar8 = -1;
          }
          else {
            sVar4 = *(short *)(*(long *)(lVar19 + 8) + lVar32 * 2);
            bVar26 = *(byte *)(*(long *)(lVar19 + 0x38) + lVar32) & 1;
            sVar8 = -1;
            if ((sVar4 != *(short *)(*(long *)(lVar19 + 0x18) + 0x34)) &&
               (sVar8 = sVar4, bVar40 != false)) {
              if (sVar4 < 0) {
                bVar40 = sVar4 != -2;
              }
              else if ((int)(uint)uVar2 <= (int)uVar37) {
                bVar40 = (*(byte *)((long)sVar4 * 0x10 + *(long *)(*(long *)(lVar19 + 0x18) + 8) + 8
                                   ) & 0xf) != 0;
              }
            }
          }
          if (bVar7) {
            iVar28 = 0;
            puVar36 = param_2 + 2;
            do {
              uVar35 = uVar27 >> ((byte)iVar28 & 0x3f);
              uVar15 = (ulong)((uint)uVar35 & 1);
              if ((uVar35 & 1) == 0) {
                pcVar22 = *(char **)puVar36;
                pcVar30 = pcVar22;
joined_r0x0044057b:
                if (pcVar30 != (char *)0x0) {
                  if ((*(uint *)(pcVar30 + 4) & 0x41000) != 0) goto code_r0x004405a3;
                  bVar7 = bVar39;
                  if (sVar8 < -1) {
                    for (pcVar24 = *(char **)(*(long *)(lVar19 + 0x50) + (long)(int)uVar37 * 0x18 +
                                             8); pcVar24 != (char *)0x0;
                        pcVar24 = *(char **)(*(long *)(pcVar24 + 0x20) + 8)) {
                      while( true ) {
                        if ((*(uint *)(pcVar24 + 4) & 0x41000) == 0) {
                          bVar9 = false;
                          goto LAB_0044077d;
                        }
                        if ((*(uint *)(pcVar24 + 4) & 0x40000) != 0) break;
                        pcVar24 = *(char **)(pcVar24 + 0x10);
                        if (pcVar24 == (char *)0x0) goto LAB_0044076b;
                      }
                    }
LAB_0044076b:
                    bVar9 = true;
LAB_0044077d:
                    do {
                      if ((*(uint *)(pcVar30 + 4) & 0x41000) == 0) {
                        if (bVar9) break;
                        iVar11 = sqlite3ExprCompare_part_0();
                        if (iVar11 == 0) {
                          pcVar22 = *(char **)puVar36;
                          goto LAB_004405ec;
                        }
                        goto LAB_004401f3;
                      }
                      if ((*(uint *)(pcVar30 + 4) & 0x40000) == 0) {
                        pcVar30 = *(char **)(pcVar30 + 0x10);
                      }
                      else {
                        pcVar30 = *(char **)(*(long *)(pcVar30 + 0x20) + 8);
                      }
                    } while (pcVar30 != (char *)0x0);
                    if (pcVar30 != pcVar24) goto LAB_004401f3;
                  }
                  else {
                    if ((((*pcVar30 + 0x5aU & 0xfd) != 0) || (*(int *)(pcVar30 + 0x2c) != iVar5)) ||
                       (*(short *)(pcVar30 + 0x30) != sVar8)) goto LAB_004401f3;
                    if (sVar8 == -1) goto LAB_00440663;
                  }
LAB_004405ec:
                  plVar16 = (long *)*param_1;
                  plVar17 = (long *)sqlite3ExprCollSeq(plVar16,pcVar22);
                  if (plVar17 == (long *)0x0) {
                    plVar17 = *(long **)(*plVar16 + 0x10);
                  }
                  while( true ) {
                    bVar20 = *(byte *)(*plVar17 + uVar15);
                    bVar1 = *(byte *)(*(long *)(*(long *)(lVar19 + 0x40) + lVar32 * 8) + uVar15);
                    if (bVar20 != bVar1) {
                      if (sqlite3UpperToLower[bVar20] == sqlite3UpperToLower[bVar1])
                      goto LAB_0044064f;
                      goto LAB_004401f3;
                    }
                    if (bVar20 == 0) break;
LAB_0044064f:
                    uVar15 = uVar15 + 1;
                  }
LAB_00440663:
                  if ((param_4 & 0x80) != 0) {
                    *(short *)(lVar13 + 0x1e) = (short)lVar32 + 1;
                  }
                  uVar12 = param_2[(long)iVar28 * 6 + 6];
                  if ((param_4 & 0x40) == 0) {
                    bVar20 = (byte)uVar12 & 1;
                    if (!bVar10) {
                      bVar10 = true;
                      local_91 = bVar26 ^ bVar20;
                      if (bVar26 != bVar20) {
                        local_88 = (byte)uVar29;
                        *param_7 = *param_7 | 1L << (local_88 & 0x3f);
                      }
                      goto LAB_004406c5;
                    }
                    if ((bVar26 ^ local_91) == bVar20) goto LAB_004406c5;
                    break;
                  }
LAB_004406c5:
                  if (((byte)uVar12 & 2) != 0) {
                    if (*(ushort *)(lVar13 + 0x18) != uVar37) break;
                    *(uint *)(lVar13 + 0x28) = *(uint *)(lVar13 + 0x28) | 0x80000;
                  }
                  local_cd = (bool)(local_cd | sVar8 == -1);
                  uVar27 = uVar27 | 1L << ((byte)iVar28 & 0x3f);
                  goto LAB_00440466;
                }
              }
              bVar7 = true;
LAB_004401f3:
              iVar28 = iVar28 + 1;
              puVar36 = puVar36 + 6;
            } while ((iVar28 < (int)uVar33) && (bVar7));
          }
          if ((uVar37 == 0) || ((int)uVar37 < (int)(uint)uVar34)) goto joined_r0x00440236;
          break;
        }
        lVar6 = *(long *)(lVar13 + 0x38);
        plVar16 = *(long **)(lVar6 + lVar32 * 8);
        uVar3 = *(ushort *)((long)plVar16 + 0x14);
        if ((uVar31 & uVar3) == 0) {
          if (((uVar3 & 1) != 0) && ((int)(uVar37 + 1) < (int)(uint)uVar2)) {
            lVar25 = lVar32 * 8 + lVar6;
            do {
              if (**(long **)(lVar25 + 8) == *plVar16) {
                bVar7 = false;
                break;
              }
              lVar25 = lVar25 + 8;
            } while (lVar6 + 8 + ((ulong)((uVar2 - 2) - uVar37) + lVar32) * 8 != lVar25);
          }
          goto joined_r0x004404d0;
        }
        bVar40 = (bool)(bVar40 & (uVar3 & 0x180) == 0);
LAB_00440466:
        lVar32 = lVar32 + 1;
      } while ((int)lVar32 < (int)(uint)local_d0);
      local_cd = (bool)(bVar40 | local_cd);
    }
joined_r0x00440236:
    if (local_cd == false) {
LAB_0044023c:
      if (uVar27 == uVar14) goto LAB_0044025c;
      uVar21 = uVar33 - 1;
      if ((int)uVar21 < 1) goto LAB_0044025a;
      if (0x3f < (int)uVar21) goto LAB_0044025c;
      goto LAB_00440a29;
    }
    local_b0 = local_b0 | *(ulong *)(lVar13 + 8);
    if (uVar33 == 0) goto LAB_00440020;
  }
  else {
    local_b0 = local_b0 | *(ulong *)(lVar13 + 8);
  }
  puVar36 = param_2 + 2;
  uVar35 = 0;
  do {
    while( true ) {
      if ((uVar27 >> (uVar35 & 0x3f) & 1) != 0) goto LAB_0044019d;
      if (*(long *)puVar36 != 0) break;
LAB_004401c7:
      uVar27 = uVar27 | 1L << ((byte)uVar35 & 0x3f);
      uVar37 = (int)uVar35 + 1;
      uVar35 = (ulong)uVar37;
      puVar36 = puVar36 + 6;
      if (uVar37 == uVar33) goto LAB_00440020;
    }
    uVar15 = sqlite3WhereExprUsageNN(param_1 + 0x4a);
    if (uVar15 == 0) {
      local_54 = 1;
      local_50 = 0;
      local_70 = exprNodeIsConstant;
      pcStack_68 = sqlite3SelectWalkFail;
      walkExpr(local_78);
      if (local_54 == 0) goto LAB_0044019d;
      goto LAB_004401c7;
    }
    if ((~local_b0 & uVar15) == 0) goto LAB_004401c7;
LAB_0044019d:
    uVar37 = (int)uVar35 + 1;
    uVar35 = (ulong)uVar37;
    puVar36 = puVar36 + 6;
  } while (uVar37 != uVar33);
LAB_00440020:
  if (uVar14 <= uVar27) {
    if (uVar27 == uVar14) goto LAB_0044025c;
    goto LAB_00440ae3;
  }
  if (uVar29 == param_5) goto LAB_00440ae3;
  uVar29 = uVar29 + 1;
  goto LAB_0044003a;
code_r0x004405a3:
  if ((*(uint *)(pcVar30 + 4) & 0x40000) == 0) {
    pcVar30 = *(char **)(pcVar30 + 0x10);
  }
  else {
    pcVar30 = *(char **)(*(long *)(pcVar30 + 0x20) + 8);
  }
  goto joined_r0x0044057b;
  while (uVar21 = uVar21 - 1, uVar21 != 0) {
LAB_00440a29:
    if ((~uVar27 & (1L << ((byte)uVar21 & 0x3f)) - 1U) == 0) goto LAB_0044025c;
  }
LAB_0044025a:
  uVar21 = 0;
LAB_0044025c:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar21;
}

