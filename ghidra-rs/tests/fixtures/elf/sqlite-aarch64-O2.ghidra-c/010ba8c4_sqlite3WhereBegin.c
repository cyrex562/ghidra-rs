
long * sqlite3WhereBegin(long *param_1,uint *param_2,long param_3,int *param_4,uint *param_5,
                        uint param_6,int param_7)

{
  bool bVar1;
  code *pcVar2;
  uint uVar3;
  int iVar4;
  undefined4 uVar5;
  byte bVar6;
  int iVar7;
  long *plVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  undefined8 uVar11;
  undefined2 uVar12;
  uint uVar13;
  byte *pbVar14;
  ushort *puVar15;
  byte *pbVar16;
  ulong uVar17;
  undefined1 *puVar18;
  short sVar19;
  ulong uVar20;
  ulong uVar21;
  long *plVar22;
  undefined1 uVar23;
  int *piVar24;
  ulong uVar25;
  long *plVar26;
  ushort uVar27;
  char *pcVar28;
  uint uVar29;
  long lVar30;
  int *piVar31;
  byte *pbVar32;
  ulong uVar33;
  long *plVar34;
  char cVar35;
  long lVar36;
  ulong uVar37;
  ulong uVar38;
  long lVar39;
  long lVar40;
  long lVar41;
  ulong uVar42;
  uint uVar43;
  undefined8 *puVar44;
  long lVar45;
  uint uVar46;
  long *plVar47;
  ulong local_140;
  long *local_120;
  long *local_118;
  int *local_110;
  long local_108;
  undefined8 local_100;
  undefined4 uStack_f8;
  int local_f4;
  code *local_f0;
  code *pcStack_e8;
  code *local_e0;
  undefined8 uStack_d8;
  undefined1 local_d0;
  undefined1 local_cf;
  byte bStack_ce;
  undefined1 uStack_cd;
  short local_cc;
  undefined2 uStack_ca;
  undefined4 uStack_c8;
  uint local_c4;
  short local_98;
  
  lVar36 = param_1[2];
  lVar39 = *param_1;
  local_100 = 0;
  uStack_f8 = 0;
  local_f4 = 0;
  if (param_4 == (int *)0x0) {
    piVar24 = (int *)0x0;
  }
  else {
    piVar24 = (int *)0x0;
    if (*param_4 < 0x40) {
      piVar24 = param_4;
    }
  }
  uVar46 = *param_2;
  if ((*(byte *)(lVar39 + 0x5c) & 0x10) != 0) {
    param_6 = param_6 & 0x7eff;
  }
  local_110 = piVar24;
  if (0x40 < (int)uVar46) {
    sqlite3ErrorMsg(param_1,"at most %d tables in a join",0x40);
    return (long *)0x0;
  }
  uVar3 = param_6 & 0x20;
  if (uVar3 != 0) {
    uVar46 = 1;
  }
  lVar30 = (long)(int)(uVar46 * 0x60 + 0x358);
  plVar8 = (long *)sqlite3DbMallocRawNN(lVar39,lVar30 + 0x60);
  if (*(char *)(lVar39 + 99) != '\0') {
    if (plVar8 == (long *)0x0) {
      return (long *)0x0;
    }
    if (*(long *)(lVar39 + 0x2f8) != 0) {
      measureAllocationSize(lVar39,plVar8);
      return (long *)0x0;
    }
    if (plVar8 < *(long **)(lVar39 + 0x1e8)) {
      if (*(long **)(lVar39 + 0x1d8) <= plVar8) {
        *plVar8 = *(long *)(lVar39 + 0x1d0);
        *(long **)(lVar39 + 0x1d0) = plVar8;
        return (long *)0x0;
      }
      if (*(long **)(lVar39 + 0x1e0) <= plVar8) {
        *plVar8 = *(long *)(lVar39 + 0x1c0);
        *(long **)(lVar39 + 0x1c0) = plVar8;
        return (long *)0x0;
      }
    }
    if (sqlite3Config != 0) {
      iVar7 = (*DAT_01118580)(plVar8);
      sqlite3Stat = sqlite3Stat - iVar7;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(plVar8);
    return (long *)0x0;
  }
  uVar43 = param_6 & 0xffff;
  *plVar8 = (long)param_1;
  plVar8[1] = (long)param_2;
  *(char *)(plVar8 + 8) = (char)uVar46;
  plVar8[2] = (long)piVar24;
  plVar8[3] = (long)param_5;
  plVar8[4] = param_3;
  plVar8[5] = -1;
  plVar47 = plVar8 + 0x6b;
  iVar7 = *(int *)((long)param_1 + 0x44) + -1;
  *(int *)((long)param_1 + 0x44) = iVar7;
  *(int *)(plVar8 + 6) = iVar7;
  *(int *)((long)plVar8 + 0x34) = iVar7;
  *(ushort *)((long)plVar8 + 0x3c) = (ushort)param_6;
  *(short *)((long)plVar8 + 0x3e) = (short)param_7;
  lVar40 = param_1[0x17];
  *(undefined8 *)((long)plVar8 + 0x49) = 0;
  *(undefined8 *)((long)plVar8 + 0x41) = 0;
  *(undefined8 *)((long)plVar8 + 0x59) = 0;
  *(undefined8 *)((long)plVar8 + 0x51) = 0;
  *(int *)(plVar8 + 7) = (int)lVar40;
  plVar8[0xc] = 0;
  fastMemset((____u8)(plVar8 + 0x6b),0,(long)(int)uVar46 * 0x60 + 0x60);
  local_108 = (long)plVar8 + lVar30;
  pcVar2 = (code *)(plVar8 + 0xd);
  local_118 = plVar8 + 0xd;
  *(long *)(local_108 + 0x38) = local_108 + 0x48;
  *(undefined2 *)(local_108 + 0x2c) = 0;
  *(undefined2 *)(local_108 + 0x30) = 3;
  *(undefined4 *)(local_108 + 0x28) = 0;
  *(undefined4 *)((long)plVar8 + 0x254) = 0;
  *(undefined1 *)((long)plVar8 + 0x79) = 0;
  plVar8[0xd] = (long)plVar8;
  plVar8[0xe] = 0;
  *(undefined8 *)((long)plVar8 + 0x7c) = 0x800000000;
  plVar8[0x11] = (long)(plVar8 + 0x12);
  local_120 = plVar8;
  sqlite3WhereSplit(plVar8 + 0xd,param_3,0x2c);
  if (uVar46 == 0) {
    if (piVar24 != (int *)0x0) {
      *(char *)((long)plVar8 + 0x41) = (char)*piVar24;
    }
    if ((uVar43 >> 8 & 1) != 0) {
      *(undefined1 *)((long)plVar8 + 0x43) = 1;
    }
    sqlite3VdbeExplain(param_1,0,"SCAN CONSTANT ROW");
  }
  else {
    lVar30 = 0;
    do {
      iVar7 = *(int *)((long)plVar8 + 0x254);
      uVar29 = param_2[lVar30 * 0x1c + 0x12];
      *(int *)((long)plVar8 + 0x254) = iVar7 + 1;
      *(uint *)((long)plVar8 + (long)iVar7 * 4 + 600) = uVar29;
      if ((((*(ushort *)((long)param_2 + lVar30 * 0x70 + 0x45) >> 2 & 1) != 0) &&
          (piVar31 = *(int **)(param_2 + lVar30 * 0x1c + 0x1a), piVar31 != (int *)0x0)) &&
         (0 < *piVar31)) {
        puVar44 = *(undefined8 **)(param_2 + lVar30 * 0x1c + 10);
        uVar37 = 0;
        iVar7 = 0;
        do {
          if (*(short *)((long)puVar44 + 0x36) <= iVar7) {
LAB_010baac0:
            sqlite3ErrorMsg(param_1,"too many arguments on %s() - max %d",*puVar44,
                            uVar37 & 0xffffffff);
            break;
          }
          lVar40 = (long)iVar7;
          puVar15 = (ushort *)(puVar44[1] + (long)iVar7 * 0x10 + 0xe);
          while( true ) {
            iVar7 = iVar7 + 1;
            if ((*puVar15 >> 1 & 1) != 0) break;
            lVar40 = lVar40 + 1;
            puVar15 = puVar15 + 8;
            if ((int)*(short *)((long)puVar44 + 0x36) == lVar40) goto LAB_010baac0;
          }
          puVar9 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (puVar9 == (undefined8 *)0x0) break;
          puVar9[8] = 0;
          puVar9[1] = 0;
          *puVar9 = 0;
          puVar9[3] = 0;
          puVar9[2] = 0;
          *(undefined1 *)puVar9 = 0xa6;
          puVar9[5] = 0;
          puVar9[4] = 0;
          puVar9[7] = 0;
          puVar9[6] = 0;
          *(undefined2 *)((long)puVar9 + 0x32) = 0xffff;
          *(undefined4 *)(puVar9 + 5) = 1;
          uVar29 = param_2[lVar30 * 0x1c + 0x12];
          *(short *)(puVar9 + 6) = (short)lVar40;
          puVar9[8] = puVar44;
          *(uint *)((long)puVar9 + 0x2c) = uVar29;
          if (*(long *)(piVar31 + uVar37 * 6 + 2) == 0) {
            lVar40 = 0;
          }
          else {
            lVar40 = exprDup(*param_1,*(long *)(piVar31 + uVar37 * 6 + 2),0,0);
          }
          puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (puVar10 == (undefined8 *)0x0) {
            if (lVar40 != 0) {
              sqlite3ExprDeleteNN(*param_1,lVar40);
            }
          }
          else {
            puVar10[8] = 0;
            puVar10[1] = 0;
            *puVar10 = 0;
            puVar10[3] = 0;
            puVar10[2] = 0;
            *(undefined1 *)puVar10 = 0xad;
            puVar10[5] = 0;
            puVar10[4] = 0;
            puVar10[7] = 0;
            puVar10[6] = 0;
            *(undefined2 *)((long)puVar10 + 0x32) = 0xffff;
            if (lVar40 != 0) {
              puVar10[2] = lVar40;
              *(uint *)((long)puVar10 + 4) = *(uint *)(lVar40 + 4) & 0x200104;
            }
            exprSetHeight(puVar10);
            if (*(int *)(*param_1 + 0x94) < *(int *)(puVar10 + 5)) {
              sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
            }
          }
          uVar11 = sqlite3PExpr(param_1,0x35,puVar9,puVar10);
          if (((byte)param_2[lVar30 * 0x1c + 0x11] >> 3 & 1) != 0) {
            sqlite3SetJoinExpr(uVar11,param_2[lVar30 * 0x1c + 0x12]);
          }
          whereClauseInsert(plVar8 + 0xd,uVar11,1);
          uVar37 = uVar37 + 1;
        } while ((long)uVar37 < (long)*piVar31);
      }
      lVar30 = lVar30 + 1;
    } while (lVar30 < (int)*param_2);
  }
  if (0 < *(int *)((long)plVar8 + 0x7c)) {
    uVar29 = *(int *)((long)plVar8 + 0x7c) + 1;
    do {
      exprAnalyze(param_2,plVar8 + 0xd,uVar29 - 2);
      uVar29 = uVar29 - 1;
    } while (1 < uVar29);
  }
  if (*(char *)(lVar39 + 99) != '\0') goto LAB_010badc8;
  if (0 < *(int *)((long)plVar8 + 0x7c)) {
    lVar40 = 0;
    lVar30 = 0;
    plVar34 = plVar8 + 0xd;
    do {
      lVar45 = plVar34[4];
      lVar41 = lVar45 + lVar40;
      if (((*(ushort *)(lVar41 + 0x12) >> 1 & 1) == 0) && (*(long *)(lVar41 + 0x30) == 0)) {
        if (uVar46 != 0) {
          uStack_d8 = 0;
          uStack_c8 = 0;
          local_c4 = 0;
          local_d0 = 0;
          local_cf = 0;
          bStack_ce = 0;
          uStack_cd = 0;
          uStack_ca = 0;
          local_f0 = (code *)0x0;
          local_cc = 1;
          pcStack_e8 = exprNodeIsDeterministic;
          local_e0 = sqlite3SelectWalkFail;
          if ((*(long *)(lVar45 + lVar40) != 0) && (walkExpr(&local_f0), local_cc == 0))
          goto LAB_010bae60;
        }
        sqlite3ExprIfFalse(param_1,*(undefined8 *)(lVar45 + lVar40),
                           *(undefined4 *)((long)plVar8 + 0x34),0x10);
        *(ushort *)(lVar41 + 0x12) = *(ushort *)(lVar41 + 0x12) | 4;
      }
LAB_010bae60:
      lVar30 = lVar30 + 1;
      lVar40 = lVar40 + 0x38;
      plVar34 = local_118;
    } while (lVar30 < *(int *)((long)local_118 + 0x14));
  }
  if ((uVar43 >> 8 & 1) != 0) {
    if (*param_2 == 1) {
      uVar29 = param_2[0x12];
      if (0 < (int)*param_5) {
        uVar37 = 0;
        do {
          for (pcVar28 = *(char **)(param_5 + uVar37 * 6 + 2); pcVar28 != (char *)0x0;
              pcVar28 = *(char **)(pcVar28 + 0x10)) {
            while( true ) {
              if ((*(uint *)(pcVar28 + 4) & 0x41000) == 0) {
                if ((((*pcVar28 != -0x58) && (*pcVar28 != -0x5a)) ||
                    (*(uint *)(pcVar28 + 0x2c) != uVar29)) || (-1 < *(short *)(pcVar28 + 0x30)))
                goto LAB_010baf18;
                goto LAB_010baf8c;
              }
              if ((*(uint *)(pcVar28 + 4) >> 0x12 & 1) == 0) break;
              pcVar28 = *(char **)(*(long *)(pcVar28 + 0x20) + 8);
              if (pcVar28 == (char *)0x0) goto LAB_010baf18;
            }
          }
LAB_010baf18:
          uVar37 = uVar37 + 1;
        } while (uVar37 != *param_5);
      }
      for (lVar30 = *(long *)(*(long *)(param_2 + 10) + 0x10); lVar30 != 0;
          lVar30 = *(long *)(lVar30 + 0x28)) {
        if ((*(char *)(lVar30 + 0x62) != '\0') && (*(long *)(lVar30 + 0x48) == 0)) {
          if (*(short *)(lVar30 + 0x5e) == 0) {
            uVar37 = 0;
          }
          else {
            uVar37 = 0;
            do {
              local_e0 = (code *)0x0;
              uStack_d8 = 0;
              local_d0 = 0;
              local_cc = 2;
              uStack_ca = 0;
              uStack_c8 = 0;
              local_cf = 1;
              bStack_ce = 1;
              local_98 = *(short *)(*(long *)(lVar30 + 8) + uVar37 * 2);
              local_f0 = pcVar2;
              pcStack_e8 = pcVar2;
              local_c4 = uVar29;
              if ((long)local_98 == -2) {
                uStack_d8 = *(undefined8 *)(*(long *)(lVar30 + 0x50) + uVar37 * 0x18 + 8);
                local_e0 = *(code **)(*(long *)(lVar30 + 0x40) + uVar37 * 8);
                local_98 = -2;
                lVar40 = whereScanInitIndexExpr(&local_f0);
                if (lVar40 != 0) goto LAB_010bb084;
LAB_010bb100:
                uVar13 = *param_5;
                if (0 < (int)uVar13) {
                  lVar40 = 0;
                  pbVar32 = *(byte **)(*(long *)(lVar30 + 0x40) + uVar37 * 8);
LAB_010bb12c:
                  pcVar28 = *(char **)(param_5 + lVar40 * 6 + 2);
                  if (pcVar28 != (char *)0x0) {
                    do {
                      while( true ) {
                        if ((*(uint *)(pcVar28 + 4) & 0x41000) == 0) {
                          if (((*pcVar28 == -0x58) || (*pcVar28 == -0x5a)) &&
                             ((*(short *)(pcVar28 + 0x30) ==
                               *(short *)(*(long *)(lVar30 + 8) + uVar37 * 2) &&
                              (*(uint *)(pcVar28 + 0x2c) == uVar29)))) {
                            puVar44 = (undefined8 *)sqlite3ExprCollSeq(param_1);
                            if (puVar44 == (undefined8 *)0x0) {
                              puVar44 = *(undefined8 **)(*param_1 + 0x10);
                            }
                            pbVar14 = (byte *)*puVar44;
                            pbVar16 = pbVar32;
                            goto LAB_010bb1e8;
                          }
                          goto LAB_010bb120;
                        }
                        if ((*(uint *)(pcVar28 + 4) >> 0x12 & 1) == 0) break;
                        pcVar28 = *(char **)(*(long *)(pcVar28 + 0x20) + 8);
                        if (pcVar28 == (char *)0x0) goto LAB_010bb120;
                      }
                      pcVar28 = *(char **)(pcVar28 + 0x10);
                    } while (pcVar28 != (char *)0x0);
                  }
                  goto LAB_010bb120;
                }
                break;
              }
              if (*(short *)(*(long *)(lVar30 + 0x18) + 0x34) == local_98) {
                local_98 = -1;
              }
              else if (-1 < local_98) {
                local_d0 = *(undefined1 *)
                            (*(long *)(*(long *)(lVar30 + 0x18) + 8) + (long)local_98 * 0x10 + 9);
                local_e0 = *(code **)(*(long *)(lVar30 + 0x40) + uVar37 * 8);
              }
              lVar40 = whereScanNext(&local_f0);
              if (lVar40 == 0) goto LAB_010bb100;
LAB_010bb084:
              lVar41 = 0;
              do {
                lVar45 = lVar41;
                if (*(long *)(lVar40 + 0x28) == 0) {
                  if ((*(ushort *)(lVar40 + 0x14) >> 1 & 1) != 0) goto LAB_010bb014;
                  lVar45 = lVar40;
                  if (lVar41 != 0) {
                    lVar45 = lVar41;
                  }
                }
                lVar40 = whereScanNext(&local_f0);
                lVar41 = lVar45;
              } while (lVar40 != 0);
              if (lVar45 == 0) goto LAB_010bb100;
LAB_010bb014:
              uVar37 = uVar37 + 1;
            } while (uVar37 < *(ushort *)(lVar30 + 0x5e));
          }
LAB_010bafd4:
          if ((uint)uVar37 == (uint)*(ushort *)(lVar30 + 0x5e)) goto LAB_010baf8c;
        }
      }
    }
    if (piVar24 == (int *)0x0) {
      plVar8[2] = (long)param_5;
      *(ushort *)((long)plVar8 + 0x3c) = *(ushort *)((long)plVar8 + 0x3c) | 0x80;
    }
  }
LAB_010bb25c:
  lVar30 = local_108;
  plVar34 = local_120;
  if ((uVar46 == 1) && ((*(ushort *)((long)local_120 + 0x3c) >> 5 & 1) == 0)) {
    lVar40 = local_120[1];
    lVar41 = *(long *)(lVar40 + 0x28);
    if ((*(char *)(lVar41 + 0x3f) == '\x01') || ((*(ushort *)(lVar40 + 0x45) >> 1 & 1) != 0))
    goto LAB_010bb31c;
    uVar29 = *(uint *)(lVar40 + 0x48);
    pcVar2 = (code *)(local_120 + 0xd);
    local_cf = 1;
    bStack_ce = 1;
    *(undefined4 *)(local_108 + 0x28) = 0;
    *(undefined2 *)(local_108 + 0x2e) = 0;
    local_e0 = (code *)0x0;
    uStack_d8 = 0;
    local_d0 = 0;
    local_cc = 0x82;
    uStack_ca = 0;
    uStack_c8 = 0;
    local_98 = -1;
    local_f0 = pcVar2;
    pcStack_e8 = pcVar2;
    local_c4 = uVar29;
    do {
      lVar45 = whereScanNext(&local_f0);
      if (lVar45 == 0) {
        lVar41 = *(long *)(lVar41 + 0x10);
        goto joined_r0x010bb584;
      }
    } while (*(long *)(lVar45 + 0x28) != 0);
    *(undefined4 *)(lVar30 + 0x28) = 0x1101;
    uVar12 = 0x21;
    **(long **)(lVar30 + 0x38) = lVar45;
    *(undefined2 *)(lVar30 + 0x2c) = 1;
    *(undefined2 *)(lVar30 + 0x18) = 1;
LAB_010bb30c:
    *(undefined2 *)(lVar30 + 0x14) = uVar12;
    uVar13 = *(uint *)(lVar30 + 0x28);
    if (uVar13 == 0) goto LAB_010bb31c;
LAB_010bb590:
    *(undefined2 *)(lVar30 + 0x16) = 1;
    plVar34[0x75] = lVar30;
    *(undefined8 *)(lVar30 + 8) = 1;
    *(uint *)((long)plVar34 + 0x35c) = uVar29;
    *(undefined2 *)((long)plVar34 + 0x46) = 1;
    if ((undefined4 *)plVar34[2] != (undefined4 *)0x0) {
      *(char *)((long)plVar34 + 0x41) = (char)*(undefined4 *)plVar34[2];
    }
    if ((*(ushort *)((long)plVar34 + 0x3c) >> 8 & 1) != 0) {
      *(undefined1 *)((long)plVar34 + 0x43) = 1;
    }
    if (1 < bStack_ce) {
      *(uint *)(lVar30 + 0x28) = uVar13 | 0x200000;
    }
LAB_010bb5e4:
    if (plVar8[2] == 0) goto LAB_010bb5ec;
  }
  else {
LAB_010bb31c:
    lVar40 = local_108;
    plVar34 = local_120;
    lVar30 = local_120[1];
    bVar6 = *(byte *)(local_120 + 8);
    lVar41 = *(long *)*local_120;
    *(undefined2 *)(local_108 + 0x2c) = 0;
    *(undefined2 *)(local_108 + 0x30) = 3;
    *(long *)(local_108 + 0x38) = local_108 + 0x48;
    *(undefined4 *)(local_108 + 0x28) = 0;
    local_f4 = 20000;
    if ((ulong)bVar6 != 0) {
      uVar37 = lVar30 + 8;
      uVar33 = 0;
      uVar42 = uVar37 + (ulong)bVar6 * 0x70;
      cVar35 = '\0';
      do {
        *(char *)(lVar40 + 0x10) = cVar35;
        uVar29 = *(uint *)((long)plVar34 + 0x254);
        local_f4 = local_f4 + 1000;
        if (0 < (int)uVar29) {
          uVar20 = 0;
          do {
            if (*(int *)((long)plVar34 + uVar20 * 4 + 600) == *(int *)(uVar37 + 0x40)) {
              lVar30 = 1L << (uVar20 & 0x3f);
              goto LAB_010bb3ec;
            }
            uVar20 = uVar20 + 1;
          } while (uVar29 != uVar20);
        }
        lVar30 = 0;
LAB_010bb3ec:
        *(long *)(lVar40 + 8) = lVar30;
        uVar20 = 0;
        if ((*(byte *)(uVar37 + 0x3c) & 10) != 0) {
          uVar20 = uVar33;
        }
        if (*(char *)(*(long *)(uVar37 + 0x20) + 0x3f) == '\x01') {
          if (uVar37 + 0x70 < uVar42) {
            uVar38 = 0;
            uVar17 = uVar37;
            uVar21 = uVar37 + 0x70;
            do {
              if ((uVar38 == 0) && ((*(byte *)(uVar17 + 0xac) & 10) == 0)) {
                uVar38 = 0;
              }
              else if (0 < (int)uVar29) {
                uVar25 = 0;
                do {
                  if (*(int *)((long)plVar34 + uVar25 * 4 + 600) == *(int *)(uVar17 + 0xb0)) {
                    uVar38 = 1L << (uVar25 & 0x3f) | uVar38;
                    break;
                  }
                  uVar25 = uVar25 + 1;
                } while (uVar29 != uVar25);
              }
              uVar25 = uVar21 + 0x70;
              uVar17 = uVar21;
              uVar21 = uVar25;
            } while (uVar25 < uVar42);
          }
          else {
            uVar38 = 0;
          }
          iVar7 = whereLoopAddVirtual(&local_120,uVar20,uVar38);
          if (iVar7 == 0) goto LAB_010bb4b4;
LAB_010bb4d0:
          uVar33 = *(ulong *)(lVar40 + 8) | uVar33;
          if (iVar7 != 0x65) {
            if (iVar7 == 0) goto LAB_010bb4f0;
            whereLoopClear(lVar41,lVar40);
            goto LAB_010bb560;
          }
          sqlite3_log(0x1c,"abbreviated query algorithm search");
        }
        else {
          iVar7 = whereLoopAddBtree(&local_120,uVar20);
          uVar38 = 0;
          if (iVar7 != 0) goto LAB_010bb4d0;
LAB_010bb4b4:
          if (*(char *)((long)local_118 + 0x11) != '\0') {
            iVar7 = whereLoopAddOr(&local_120,uVar20,uVar38);
            goto LAB_010bb4d0;
          }
          uVar33 = *(ulong *)(lVar40 + 8) | uVar33;
LAB_010bb4f0:
          if (*(char *)(lVar41 + 99) != '\0') break;
        }
        uVar37 = uVar37 + 0x70;
        cVar35 = cVar35 + '\x01';
      } while (uVar37 < uVar42);
    }
    whereLoopClear(lVar41,lVar40);
    wherePathSolver(plVar8,0);
    if (*(char *)(lVar39 + 99) != '\0') {
LAB_010bb560:
      if (plVar8 == (long *)0x0) {
        return (long *)0x0;
      }
      goto LAB_010badc8;
    }
    if (plVar8[2] != 0) {
      wherePathSolver(plVar8,*(ushort *)((long)plVar8 + 0x46) + 1);
      if (*(char *)(lVar39 + 99) != '\0') goto LAB_010badc8;
      goto LAB_010bb5e4;
    }
LAB_010bb5ec:
    if ((*(byte *)(lVar39 + 0x31) >> 4 & 1) != 0) {
      plVar8[0xc] = -1;
    }
  }
  if (((int)param_1[6] != 0) || (*(char *)(lVar39 + 99) != '\0')) goto LAB_010badc8;
  local_140 = 0xffffffffffffffff;
  if (((uVar43 >> 10 & 1) == 0) && ((param_5 != (uint *)0x0 && (1 < *(byte *)(plVar8 + 8))))) {
    if ((*(byte *)(lVar39 + 0x5d) & 1) == 0) {
      uVar37 = sqlite3WhereExprListUsage(plVar8 + 0x4a);
      if (local_110 != (int *)0x0) {
        uVar33 = sqlite3WhereExprListUsage(plVar8 + 0x4a);
        uVar37 = uVar33 | uVar37;
      }
      uVar33 = (ulong)*(byte *)(plVar8 + 8);
      if (1 < uVar33) {
        local_140 = 0xffffffffffffffff;
        uVar42 = uVar33;
        do {
          uVar29 = (uint)uVar33;
          lVar40 = *(long *)((long)(plVar47 + (uVar42 - 1) * 0xc) + 0x50);
          lVar30 = plVar8[1] + (ulong)*(byte *)(lVar40 + 0x10) * 0x70;
          if (((*(byte *)(lVar30 + 0x44) >> 3 & 1) != 0) &&
             ((((uVar43 >> 8 & 1) != 0 || ((*(byte *)(lVar40 + 0x29) >> 4 & 1) != 0)) &&
              (uVar20 = *(ulong *)(lVar40 + 8), (uVar20 & uVar37) == 0)))) {
            if (0 < *(int *)((long)local_118 + 0x14)) {
              plVar22 = (long *)local_118[4];
              plVar26 = plVar22 + (long)*(int *)((long)local_118 + 0x14) * 7;
              plVar34 = plVar22;
              do {
                if (((plVar34[6] & uVar20) != 0) &&
                   (((*(byte *)(*plVar34 + 4) & 1) == 0 ||
                    (*(int *)(*plVar34 + 0x34) != *(int *)(lVar30 + 0x48))))) goto LAB_010bb7d0;
                plVar34 = plVar34 + 7;
              } while (plVar34 < plVar26);
              do {
                if ((plVar22[6] & uVar20) != 0) {
                  *(ushort *)((long)plVar22 + 0x12) = *(ushort *)((long)plVar22 + 0x12) | 4;
                }
                plVar22 = plVar22 + 7;
              } while (plVar22 < plVar26);
            }
            if (uVar42 != (uVar33 & 0xff)) {
              memmoveFast((____u8)(plVar47 + (uVar42 - 1) * 0xc),(____u8)(plVar47 + uVar42 * 0xc),
                          (long)((ulong)((uVar29 & 0xff) - (int)uVar42) * 0x6000000000) >> 0x20);
              uVar29 = (uint)*(byte *)(plVar8 + 8);
            }
            uVar33 = (ulong)(uVar29 - 1);
            uVar46 = uVar46 - 1;
            *(char *)(plVar8 + 8) = (char)(uVar29 - 1);
            local_140 = local_140 & (uVar20 ^ 0xffffffffffffffff);
          }
LAB_010bb7d0:
          bVar1 = 2 < (long)uVar42;
          uVar42 = uVar42 - 1;
        } while (bVar1);
        goto LAB_010bb8e0;
      }
    }
    local_140 = 0xffffffffffffffff;
  }
LAB_010bb8e0:
  *(int *)(*plVar8 + 0xb8) = *(int *)(*plVar8 + 0xb8) + (int)*(short *)((long)plVar8 + 0x46);
  if ((uVar43 >> 2 & 1) == 0) {
    uVar27 = 0;
  }
  else {
    uVar29 = *(uint *)(plVar8[0x75] + 0x28);
    if ((uVar29 >> 0xc & 1) == 0) {
      if ((((uVar43 >> 3 & 1) == 0) ||
          (lVar30 = *(long *)(param_2 + 10), *(char *)(lVar30 + 0x3f) == '\x01')) ||
         ((uVar23 = 2, (uVar43 >> 4 & 1) == 0 && ((uVar29 >> 0xd & 1) != 0)))) {
        uVar27 = 0;
        goto LAB_010bb990;
      }
    }
    else {
      uVar23 = 1;
      lVar30 = *(long *)(param_2 + 10);
    }
    uVar27 = 0;
    *(undefined1 *)((long)plVar8 + 0x42) = uVar23;
    if (((uVar29 >> 6 & 1) != 0) && ((*(uint *)(lVar30 + 0x30) >> 7 & 1) == 0)) {
      *(uint *)(plVar8[0x75] + 0x28) = uVar29 & 0xffffffbf;
      uVar27 = (ushort)param_6 & 8;
    }
  }
LAB_010bb990:
  if ((int)uVar46 < 1) {
    uVar5 = *(undefined4 *)(lVar36 + 0x98);
    *(undefined4 *)(plVar8 + 9) = uVar5;
    if (*(char *)(lVar39 + 99) == '\0') {
      *(undefined4 *)((long)plVar8 + 0x4c) = uVar5;
      return plVar8;
    }
  }
  else {
    uVar43 = 0;
    do {
      uVar37 = (ulong)*(byte *)((long)plVar47 + 0x34);
      puVar44 = *(undefined8 **)(param_2 + uVar37 * 0x1c + 10);
      if (puVar44[0xc] == 0) {
        uVar29 = 0xffff8000;
      }
      else {
        uVar29 = 0xffffffff;
        plVar34 = (long *)(*(long *)(lVar39 + 0x20) + 0x18);
        do {
          lVar30 = *plVar34;
          uVar29 = uVar29 + 1;
          plVar34 = plVar34 + 4;
        } while (lVar30 != puVar44[0xc]);
      }
      lVar30 = plVar47[10];
      if (((*(byte *)((long)puVar44 + 0x31) >> 6 & 1) == 0) &&
         (*(char *)((long)puVar44 + 0x3f) != '\x02')) {
        if ((*(uint *)(lVar30 + 0x28) >> 10 & 1) == 0) {
          if (*(char *)((long)puVar44 + 0x3f) != '\x01') {
            if ((*(uint *)(lVar30 + 0x28) & 0x40) == 0 && uVar3 == 0) {
              uVar13 = param_2[uVar37 * 0x1c + 0x12];
              if (*(char *)((long)plVar8 + 0x42) == '\0') {
                uVar11 = 100;
              }
              else {
                uVar11 = 0x65;
                *(uint *)(plVar8 + 5) = uVar13;
              }
              sqlite3OpenTable(param_1,uVar13,uVar29,puVar44,uVar11);
              if (((*(char *)((long)plVar8 + 0x42) == '\0') &&
                  (*(short *)((long)puVar44 + 0x36) < 0x40)) &&
                 ((*(byte *)(puVar44 + 6) & 0xe0) == 0)) {
                lVar40 = 0;
                if (*(long *)(param_2 + uVar37 * 0x1c + 0x18) != 0) {
                  lVar40 = 0x40 - LZCOUNT(*(long *)(param_2 + uVar37 * 0x1c + 0x18));
                }
                sqlite3VdbeChangeP4(lVar36,0xffffffff,lVar40,0xfffffffd);
              }
              if (0 < (int)*(uint *)(lVar36 + 0x98)) {
                *(ushort *)
                 (*(long *)(lVar36 + 0x90) + (ulong)*(uint *)(lVar36 + 0x98) * 0x18 + -0x16) =
                     uVar27;
              }
            }
            else {
              sqlite3TableLock(param_1,uVar29,*(undefined4 *)(puVar44 + 5),0,*puVar44);
            }
          }
        }
        else {
          for (plVar34 = (long *)puVar44[10]; (plVar34 != (long *)0x0 && (*plVar34 != lVar39));
              plVar34 = (long *)plVar34[5]) {
          }
          sqlite3VdbeAddOp4(lVar36,0xab,param_2[uVar37 * 0x1c + 0x12],0,0,plVar34,0xfffffff4);
        }
      }
      if ((*(byte *)(lVar30 + 0x29) >> 1 & 1) != 0) {
        lVar40 = *(long *)(lVar30 + 0x20);
        if (((*(char *)(puVar44 + 6) < '\0') && (uVar3 != 0)) &&
           ((*(ushort *)(lVar40 + 99) & 3) == 2)) {
          *(undefined4 *)(plVar47 + 1) = *(undefined4 *)((long)plVar47 + 4);
        }
        else {
          iVar7 = param_7;
          if (*(char *)((long)plVar8 + 0x42) == '\0') {
            if (param_7 == 0 || uVar3 == 0) {
              uVar23 = 100;
              iVar7 = *(int *)((long)param_1 + 0x34);
              *(int *)((long)param_1 + 0x34) = iVar7 + 1;
            }
            else {
              uVar23 = 99;
            }
          }
          else {
            lVar41 = *(long *)(*(long *)(param_2 + uVar37 * 0x1c + 10) + 0x10);
            if ((lVar41 != 0) && (lVar41 != lVar40)) {
              do {
                lVar41 = *(long *)(lVar41 + 0x28);
                iVar7 = iVar7 + 1;
                if (lVar41 == 0) break;
              } while (lVar41 != lVar40);
            }
            *(int *)((long)plVar8 + 0x2c) = iVar7;
            uVar23 = 0x65;
          }
          *(int *)(plVar47 + 1) = iVar7;
          iVar4 = *(int *)(lVar36 + 0x98);
          uVar5 = *(undefined4 *)(lVar40 + 0x58);
          if (iVar4 < *(int *)(lVar36 + 0x9c)) {
            puVar18 = (undefined1 *)(*(long *)(lVar36 + 0x90) + (long)iVar4 * 0x18);
            *(int *)(lVar36 + 0x98) = iVar4 + 1;
            *puVar18 = uVar23;
            *(undefined2 *)(puVar18 + 2) = 0;
            *(int *)(puVar18 + 4) = iVar7;
            *(undefined4 *)(puVar18 + 8) = uVar5;
            *(uint *)(puVar18 + 0xc) = uVar29;
            *(undefined8 *)(puVar18 + 0x10) = 0;
            puVar18[1] = 0;
          }
          else {
            growOp3(lVar36);
          }
          plVar34 = (long *)param_1[2];
          lVar40 = sqlite3KeyInfoOfIndex(param_1,lVar40);
          if (lVar40 != 0) {
            if (*(char *)(*plVar34 + 99) == '\0') {
              lVar41 = plVar34[0x12] + (long)(int)plVar34[0x13] * 0x18;
              *(undefined1 *)(lVar41 + -0x17) = 0xf7;
              *(long *)(lVar41 + -8) = lVar40;
            }
            else if (*(long *)(*plVar34 + 0x2f8) == 0) {
              sqlite3KeyInfoUnref();
            }
          }
          if (((((*(uint *)(lVar30 + 0x28) & 0xf) != 0) &&
               ((*(uint *)(lVar30 + 0x28) & 0x188002) == 0)) &&
              ((*(ushort *)((long)plVar8 + 0x3c) & 1) == 0)) &&
             ((*(char *)((long)plVar8 + 0x43) != '\x02' && (0 < (int)*(uint *)(lVar36 + 0x98))))) {
            *(undefined2 *)
             (*(long *)(lVar36 + 0x90) + (ulong)*(uint *)(lVar36 + 0x98) * 0x18 + -0x16) = 2;
          }
        }
      }
      if (-1 < (int)uVar29) {
        uVar13 = 1 << (ulong)(uVar29 & 0x1f);
        plVar34 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar34 = (long *)param_1[0x14];
        }
        if (((*(uint *)((long)plVar34 + 0x74) & uVar13) == 0) &&
           (*(uint *)((long)plVar34 + 0x74) = *(uint *)((long)plVar34 + 0x74) | uVar13, uVar29 == 1)
           ) {
          sqlite3OpenTempDatabase();
        }
      }
      uVar43 = uVar43 + 1;
      plVar47 = plVar47 + 0xc;
    } while (uVar43 != uVar46);
    *(undefined4 *)(plVar8 + 9) = *(undefined4 *)(lVar36 + 0x98);
    if (*(char *)(lVar39 + 99) == '\0') {
      lVar30 = 0;
      iVar7 = 0;
      while (((int)param_1[6] == 0 &&
             (((*(byte *)(*(long *)((long)plVar8 + lVar30 + 0x3a8) + 0x29) >> 6 & 1) == 0 ||
              (constructAutomaticIndex
                         (param_1,plVar8 + 0xd,
                          param_2 + (ulong)*(byte *)((long)plVar8 + lVar30 + 0x38c) * 0x1c + 2,
                          local_140,(long)plVar8 + lVar30 + 0x358), *(char *)(lVar39 + 99) == '\0'))
             ))) {
        sqlite3WhereExplainOneScan(param_1,param_2,(long)plVar8 + lVar30 + 0x358,param_6);
        *(undefined4 *)((long)plVar8 + lVar30 + 0x378) = *(undefined4 *)(lVar36 + 0x98);
        local_140 = sqlite3WhereCodeOneLoopStart
                              (param_1,lVar36,plVar8,iVar7,(long)plVar8 + lVar30 + 0x358,local_140);
        lVar40 = lVar30 + 0x370;
        lVar30 = lVar30 + 0x60;
        iVar7 = iVar7 + 1;
        *(undefined4 *)(plVar8 + 6) = *(undefined4 *)((long)plVar8 + lVar40);
        if ((ulong)uVar46 * 0x60 == lVar30) {
          *(undefined4 *)((long)plVar8 + 0x4c) = *(undefined4 *)(lVar36 + 0x98);
          return plVar8;
        }
      }
    }
  }
LAB_010badc8:
  whereUndoExprMods(plVar8);
  *(int *)(param_1 + 0x17) = (int)plVar8[7];
  whereInfoFree(lVar39,plVar8);
  return (long *)0x0;
LAB_010bb1e8:
  bVar6 = *pbVar14;
  if (bVar6 == *pbVar16) {
    if (bVar6 == 0) {
      sVar19 = *(short *)(*(long *)(lVar30 + 8) + uVar37 * 2);
      if ((long)sVar19 < 0) {
        if (sVar19 == -1) goto LAB_010bb014;
        goto LAB_010bafd4;
      }
      if ((*(byte *)(*(long *)(*(long *)(lVar30 + 0x18) + 8) + (long)sVar19 * 0x10 + 8) & 0xf) != 0)
      goto LAB_010bb014;
      goto LAB_010bafd4;
    }
  }
  else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar16]) goto LAB_010bb11c;
  pbVar14 = pbVar14 + 1;
  pbVar16 = pbVar16 + 1;
  goto LAB_010bb1e8;
LAB_010bb11c:
  uVar13 = *param_5;
LAB_010bb120:
  lVar40 = lVar40 + 1;
  if ((int)uVar13 <= lVar40) goto LAB_010bafd4;
  goto LAB_010bb12c;
LAB_010baf8c:
  *(undefined1 *)((long)plVar8 + 0x43) = 1;
  goto LAB_010bb25c;
joined_r0x010bb584:
  if (lVar41 == 0) goto LAB_010bb588;
  if (((*(char *)(lVar41 + 0x62) != '\0') && (*(long *)(lVar41 + 0x48) == 0)) &&
     (*(ushort *)(lVar41 + 0x5e) < 4)) {
    sVar19 = 2;
    if ((*(ushort *)(lVar41 + 99) & 8) != 0) {
      sVar19 = 0x82;
    }
    if (*(ushort *)(lVar41 + 0x5e) == 0) {
      uVar37 = 0;
    }
    else {
      uVar37 = 0;
      do {
        local_e0 = (code *)0x0;
        uStack_d8 = 0;
        local_d0 = 0;
        uStack_ca = 0;
        uStack_c8 = 0;
        local_cf = 1;
        bStack_ce = 1;
        local_98 = *(short *)(*(long *)(lVar41 + 8) + uVar37 * 2);
        local_cc = sVar19;
        if ((long)local_98 == -2) {
          uStack_d8 = *(undefined8 *)(*(long *)(lVar41 + 0x50) + uVar37 * 0x18 + 8);
          local_e0 = *(code **)(*(long *)(lVar41 + 0x40) + uVar37 * 8);
          local_98 = -2;
          local_f0 = pcVar2;
          pcStack_e8 = pcVar2;
          local_c4 = uVar29;
          lVar45 = whereScanInitIndexExpr(&local_f0);
        }
        else {
          if (*(short *)(*(long *)(lVar41 + 0x18) + 0x34) == local_98) {
            local_98 = -1;
          }
          else if (-1 < local_98) {
            local_d0 = *(undefined1 *)
                        (*(long *)(*(long *)(lVar41 + 0x18) + 8) + (long)local_98 * 0x10 + 9);
            local_e0 = *(code **)(*(long *)(lVar41 + 0x40) + uVar37 * 8);
          }
          local_f0 = pcVar2;
          pcStack_e8 = pcVar2;
          local_c4 = uVar29;
          lVar45 = whereScanNext(&local_f0);
        }
        while( true ) {
          if (lVar45 == 0) goto LAB_010bb688;
          if (*(long *)(lVar45 + 0x28) == 0) break;
          lVar45 = whereScanNext(&local_f0);
        }
        *(long *)(*(long *)(lVar30 + 0x38) + uVar37 * 8) = lVar45;
        uVar37 = uVar37 + 1;
      } while (uVar37 < *(ushort *)(lVar41 + 0x5e));
    }
LAB_010bb688:
    if ((uint)uVar37 == (uint)*(ushort *)(lVar41 + 0x5e)) {
      *(undefined4 *)(lVar30 + 0x28) = 0x1201;
      if (((*(ushort *)(lVar41 + 99) >> 5 & 1) != 0) ||
         ((*(ulong *)(lVar41 + 0x68) & *(ulong *)(lVar40 + 0x60)) == 0)) {
        *(undefined4 *)(lVar30 + 0x28) = 0x1241;
      }
      uVar12 = 0x27;
      *(short *)(lVar30 + 0x2c) = (short)uVar37;
      *(short *)(lVar30 + 0x18) = (short)uVar37;
      *(long *)(lVar30 + 0x20) = lVar41;
      goto LAB_010bb30c;
    }
  }
  lVar41 = *(long *)(lVar41 + 0x28);
  goto joined_r0x010bb584;
LAB_010bb588:
  uVar13 = *(uint *)(lVar30 + 0x28);
  if (uVar13 != 0) goto LAB_010bb590;
  goto LAB_010bb31c;
}

