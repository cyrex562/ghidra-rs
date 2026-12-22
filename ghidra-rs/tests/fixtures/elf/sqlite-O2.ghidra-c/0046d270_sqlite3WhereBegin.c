
long * sqlite3WhereBegin(long *param_1,int *param_2,long param_3,int *param_4,int *param_5,
                        ushort param_6,int param_7)

{
  byte *pbVar1;
  byte bVar2;
  short sVar3;
  ushort uVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  int *piVar8;
  undefined4 *puVar9;
  undefined8 uVar10;
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  short sVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  undefined4 uVar18;
  long *plVar19;
  long *plVar20;
  long *plVar21;
  undefined8 *puVar22;
  ulong uVar23;
  undefined8 *puVar24;
  undefined1 uVar25;
  uint uVar26;
  undefined1 *puVar27;
  uint uVar28;
  ulong uVar29;
  char *pcVar30;
  byte bVar31;
  int iVar32;
  long lVar33;
  long *plVar34;
  int iVar35;
  long lVar36;
  ulong uVar37;
  long *plVar38;
  undefined8 uVar39;
  int *piVar40;
  long lVar41;
  int iVar42;
  ulong uVar43;
  ulong uVar44;
  long lVar45;
  undefined2 uVar46;
  ulong uVar47;
  char cVar48;
  undefined8 *puVar49;
  long *__s;
  ulong uVar50;
  long in_FS_OFFSET;
  bool bVar51;
  ulong local_1e8;
  ulong local_1d8;
  long local_180;
  int local_170;
  uint local_16c;
  undefined1 local_118 [16];
  undefined1 local_108 [16];
  undefined1 local_f8 [16];
  undefined1 local_e8 [16];
  undefined1 local_d8 [16];
  undefined1 local_c8 [16];
  undefined8 *local_b8;
  undefined8 *puStack_b0;
  undefined1 local_a8 [16];
  undefined1 local_98;
  undefined2 local_97;
  undefined8 local_94;
  undefined4 local_8c;
  undefined2 local_60;
  long local_40;
  
  lVar6 = *param_1;
  lVar7 = param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_118 = (undefined1  [16])0x0;
  local_f8 = (undefined1  [16])0x0;
  if ((param_4 != (int *)0x0) && (0x3f < *param_4)) {
    param_4 = (int *)0x0;
  }
  local_108._8_8_ = 0;
  local_108._0_8_ = param_4;
  if ((*(byte *)(lVar6 + 0x5c) & 0x10) != 0) {
    param_6 = param_6 & 0xfeff;
  }
  local_170 = *param_2;
  if (local_170 < 0x41) {
    if ((param_6 & 0x20) == 0) {
      lVar33 = (long)((local_170 * 3 + -3) * 0x20 + 0x3b8);
    }
    else {
      local_170 = 1;
      lVar33 = 0x3b8;
    }
    plVar19 = (long *)sqlite3DbMallocRawNN(lVar6);
    if (*(char *)(lVar6 + 99) == '\0') {
      *plVar19 = (long)param_1;
      plVar19[5] = -1;
      *(char *)(plVar19 + 8) = (char)local_170;
      plVar19[1] = (long)param_2;
      iVar14 = *(int *)((long)param_1 + 0x44);
      plVar19[2] = (long)param_4;
      iVar14 = iVar14 + -1;
      plVar19[4] = param_3;
      plVar19[3] = (long)param_5;
      *(int *)((long)param_1 + 0x44) = iVar14;
      plVar19[6] = CONCAT44(iVar14,iVar14);
      *(ushort *)((long)plVar19 + 0x3c) = param_6;
      *(undefined2 *)((long)plVar19 + 0x3e) = (undefined2)param_7;
      lVar36 = param_1[0x17];
      __s = plVar19 + 0x6b;
      *(undefined1 (*) [16])((long)plVar19 + 0x51) = (undefined1  [16])0x0;
      *(int *)(plVar19 + 7) = (int)lVar36;
      plVar19[0xc] = 0;
      *(undefined1 (*) [16])((long)plVar19 + 0x41) = (undefined1  [16])0x0;
      memset(__s,0,(long)(local_170 + 1) * 0x60);
      lVar33 = lVar33 + (long)plVar19;
      plVar21 = plVar19 + 0xd;
      *(undefined2 *)(lVar33 + 0x2c) = 0;
      *(long *)(lVar33 + 0x38) = lVar33 + 0x48;
      *(undefined2 *)(lVar33 + 0x30) = 3;
      *(undefined4 *)(lVar33 + 0x28) = 0;
      *(undefined8 *)((long)plVar19 + 0x7c) = 0x800000000;
      *(undefined4 *)((long)plVar19 + 0x254) = 0;
      plVar19[0xd] = (long)plVar19;
      *(undefined1 *)((long)plVar19 + 0x79) = 0;
      plVar19[0xe] = 0;
      plVar19[0x11] = (long)(plVar19 + 0x12);
      local_118._8_8_ = plVar21;
      local_118._0_8_ = plVar19;
      local_108._8_8_ = lVar33;
      sqlite3WhereSplit(plVar21,param_3,0x2c);
      if (local_170 == 0) {
        if (param_4 != (int *)0x0) {
          *(char *)((long)plVar19 + 0x41) = (char)*param_4;
        }
        if ((param_6 & 0x100) != 0) {
          *(undefined1 *)((long)plVar19 + 0x43) = 1;
        }
        sqlite3VdbeExplain(param_1,0,"SCAN CONSTANT ROW");
      }
      else {
        iVar14 = 0;
        plVar34 = (long *)(param_2 + 10);
        do {
          lVar33 = plVar34[4];
          iVar32 = *(int *)((long)plVar19 + 0x254);
          *(int *)((long)plVar19 + 0x254) = iVar32 + 1;
          *(int *)((long)plVar19 + (long)iVar32 * 4 + 600) = (int)lVar33;
          if ((((*(byte *)((long)param_2 + (long)iVar14 * 0x70 + 0x45) & 4) != 0) &&
              (piVar8 = (int *)plVar34[8], piVar8 != (int *)0x0)) && (0 < *piVar8)) {
            puVar49 = (undefined8 *)*plVar34;
            uVar37 = 0;
            iVar32 = 0;
            do {
              if (*(short *)((long)puVar49 + 0x36) <= iVar32) {
LAB_0046de50:
                sqlite3ErrorMsg(param_1,"too many arguments on %s() - max %d",*puVar49,
                                uVar37 & 0xffffffff);
                break;
              }
              lVar33 = (long)iVar32 * 0x10 + puVar49[1];
              iVar15 = iVar32;
              while ((*(byte *)(lVar33 + 0xe) & 2) == 0) {
                iVar15 = iVar15 + 1;
                lVar33 = lVar33 + 0x10;
                if (*(short *)((long)puVar49 + 0x36) == iVar15) goto LAB_0046de50;
              }
              puVar27 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,0x48);
              if (puVar27 == (undefined1 *)0x0) break;
              *puVar27 = 0xa6;
              *(undefined1 (*) [16])(puVar27 + 0x31) = (undefined1  [16])0x0;
              iVar32 = iVar15 + 1;
              *(undefined1 (*) [16])(puVar27 + 0x21) = (undefined1  [16])0x0;
              *(undefined8 *)(puVar27 + 0x40) = 0;
              *(undefined1 (*) [16])(puVar27 + 1) = (undefined1  [16])0x0;
              *(undefined1 (*) [16])(puVar27 + 0x11) = (undefined1  [16])0x0;
              *(undefined2 *)(puVar27 + 0x32) = 0xffff;
              *(undefined4 *)(puVar27 + 0x28) = 1;
              lVar33 = plVar34[4];
              *(short *)(puVar27 + 0x30) = (short)iVar15;
              *(int *)(puVar27 + 0x2c) = (int)lVar33;
              lVar33 = *(long *)(piVar8 + uVar37 * 6 + 2);
              *(undefined8 **)(puVar27 + 0x40) = puVar49;
              uVar39 = 0;
              if (lVar33 != 0) {
                uVar39 = exprDup(*param_1,lVar33,0,0);
              }
              uVar39 = sqlite3PExpr(param_1,0xad,uVar39,0);
              uVar39 = sqlite3PExpr(param_1,0x35,puVar27,uVar39);
              if ((*(byte *)((long)plVar34 + 0x1c) & 8) != 0) {
                sqlite3SetJoinExpr(uVar39,(int)plVar34[4]);
              }
              uVar37 = uVar37 + 1;
              whereClauseInsert(plVar21,uVar39,1);
            } while ((int)uVar37 < *piVar8);
          }
          iVar14 = iVar14 + 1;
          plVar34 = plVar34 + 0xe;
        } while (iVar14 < *param_2);
      }
      iVar14 = *(int *)((long)plVar19 + 0x7c) + -1;
      if (-1 < iVar14) {
        do {
          exprAnalyze(param_2,plVar21,iVar14);
          bVar51 = iVar14 != 0;
          iVar14 = iVar14 + -1;
        } while (bVar51);
      }
      if (*(char *)(lVar6 + 99) != '\0') goto LAB_0046d6bf;
      if (0 < *(int *)(local_118._8_8_ + 0x14)) {
        lVar36 = 0;
        lVar33 = local_118._8_8_;
        do {
          plVar34 = (long *)(lVar36 * 0x38 + *(long *)(lVar33 + 0x20));
          if (((*(byte *)((long)plVar34 + 0x12) & 2) == 0) && (plVar34[6] == 0)) {
            if (local_170 == 0) {
LAB_0046d5f5:
              sqlite3ExprIfFalse(param_1,*plVar34,*(undefined4 *)((long)plVar19 + 0x34),0x10);
              *(ushort *)((long)plVar34 + 0x12) = *(ushort *)((long)plVar34 + 0x12) | 4;
            }
            else {
              local_e8 = ZEXT816(0x40a640) << 0x40;
              local_d8 = ZEXT816(0x4048d0);
              local_c8._6_10_ = SUB1610((undefined1  [16])0x0,6);
              local_c8._0_6_ = 0x100000000;
              if (*plVar34 == 0) goto LAB_0046d5f5;
              walkExpr(local_e8);
              if (local_c8._4_2_ != 0) goto LAB_0046d5f5;
            }
            lVar33 = local_118._8_8_;
          }
          lVar36 = lVar36 + 1;
        } while ((int)lVar36 < *(int *)(lVar33 + 0x14));
      }
      local_16c._0_2_ = param_6 & 0x100;
      if ((param_6 & 0x100) != 0) {
        if (*param_2 == 1) {
          iVar14 = param_2[0x12];
          if (0 < *param_5) {
            piVar40 = param_5 + 2;
            piVar8 = piVar40 + (long)*param_5 * 6;
            do {
              for (pcVar30 = *(char **)piVar40; pcVar30 != (char *)0x0;
                  pcVar30 = *(char **)(*(long *)(pcVar30 + 0x20) + 8)) {
                while( true ) {
                  if ((*(uint *)(pcVar30 + 4) & 0x41000) == 0) {
                    if ((((*pcVar30 + 0x5aU & 0xfd) != 0) || (iVar14 != *(int *)(pcVar30 + 0x2c)))
                       || (-1 < *(short *)(pcVar30 + 0x30))) goto joined_r0x0046f24d;
                    goto LAB_0046f11c;
                  }
                  if ((*(uint *)(pcVar30 + 4) & 0x40000) != 0) break;
                  pcVar30 = *(char **)(pcVar30 + 0x10);
                  if (pcVar30 == (char *)0x0) goto joined_r0x0046f24d;
                }
              }
joined_r0x0046f24d:
              piVar40 = piVar40 + 6;
            } while (piVar40 != piVar8);
          }
          lVar33 = *(long *)(*(long *)(param_2 + 10) + 0x10);
          if (lVar33 != 0) {
LAB_0046f03d:
            if ((*(char *)(lVar33 + 0x62) == '\0') || (*(long *)(lVar33 + 0x48) != 0))
            goto LAB_0046f030;
            if (*(short *)(lVar33 + 0x5e) != 0) {
              uVar37 = 0;
              do {
                uVar28 = (uint)uVar37;
                lVar36 = sqlite3WhereFindTerm
                                   (plVar21,iVar14,uVar37 & 0xffffffff,0xffffffffffffffff,2,lVar33);
                if (lVar36 == 0) {
                  if (0 < *param_5) {
                    lVar45 = 0;
                    lVar36 = *(long *)(*(long *)(lVar33 + 0x40) + uVar37 * 8);
                    do {
                      for (pcVar30 = *(char **)(param_5 + lVar45 * 6 + 2); pcVar30 != (char *)0x0;
                          pcVar30 = *(char **)(*(long *)(pcVar30 + 0x20) + 8)) {
                        while( true ) {
                          if ((*(uint *)(pcVar30 + 4) & 0x41000) == 0) {
                            if ((((*pcVar30 + 0x5aU & 0xfd) != 0) ||
                                (*(short *)(pcVar30 + 0x30) !=
                                 *(short *)(*(long *)(lVar33 + 8) + uVar37 * 2))) ||
                               (iVar14 != *(int *)(pcVar30 + 0x2c))) goto LAB_0046f100;
                            plVar34 = (long *)sqlite3ExprCollSeq(param_1);
                            if (plVar34 == (long *)0x0) {
                              plVar34 = *(long **)(*param_1 + 0x10);
                            }
                            lVar41 = 0;
                            goto LAB_0046f1da;
                          }
                          if ((*(uint *)(pcVar30 + 4) & 0x40000) != 0) break;
                          pcVar30 = *(char **)(pcVar30 + 0x10);
                          if (pcVar30 == (char *)0x0) goto LAB_0046f100;
                        }
                      }
LAB_0046f100:
                      lVar45 = lVar45 + 1;
                    } while ((int)lVar45 < *param_5);
                  }
LAB_0046f108:
                  uVar4 = *(ushort *)(lVar33 + 0x5e);
                  goto LAB_0046f10c;
                }
LAB_0046f060:
                uVar4 = *(ushort *)(lVar33 + 0x5e);
                if ((int)(uint)uVar4 <= (int)(uVar28 + 1)) goto LAB_0046f215;
LAB_0046f071:
                uVar37 = uVar37 + 1;
              } while( true );
            }
LAB_0046f11c:
            *(undefined1 *)((long)plVar19 + 0x43) = 1;
            goto LAB_0046d734;
          }
        }
LAB_0046f35c:
        if (param_4 == (int *)0x0) {
          *(ushort *)((long)plVar19 + 0x3c) = *(ushort *)((long)plVar19 + 0x3c) | 0x80;
          plVar19[2] = (long)param_5;
        }
      }
LAB_0046d734:
      uVar39 = local_118._0_8_;
      lVar33 = *(long *)(local_118._0_8_ + 8);
      puVar49 = (undefined8 *)local_118._0_8_;
      if (((local_170 != 1) || ((*(byte *)(local_118._0_8_ + 0x3c) & 0x20) != 0)) ||
         ((lVar36 = *(long *)(lVar33 + 0x28), *(char *)(lVar36 + 0x3f) == '\x01' ||
          ((*(byte *)(lVar33 + 0x45) & 2) != 0)))) {
LAB_0046d74b:
        uVar39 = local_108._8_8_;
        lVar36 = local_108._8_8_ + 0x48;
        uVar37 = lVar33 + 8 + (ulong)*(byte *)(puVar49 + 8) * 0x70;
        lVar45 = *(long *)*puVar49;
        *(undefined4 *)(local_108._8_8_ + 0x28) = 0;
        *(long *)(local_108._8_8_ + 0x38) = lVar36;
        *(undefined2 *)(local_108._8_8_ + 0x2c) = 0;
        *(undefined2 *)(local_108._8_8_ + 0x30) = 3;
        local_f8._12_4_ = 20000;
        if (lVar33 + 8U < uVar37) {
          uVar50 = 0;
          uVar47 = lVar33 + 0x78;
          cVar48 = '\0';
          iVar14 = 20000;
          do {
            *(char *)(uVar39 + 0x10) = cVar48;
            iVar32 = *(int *)((long)puVar49 + 0x254);
            local_f8._12_4_ = iVar14 + 1000;
            if (0 < iVar32) {
              lVar33 = 0;
              do {
                if (*(int *)(uVar47 - 0x30) == *(int *)((long)puVar49 + lVar33 * 4 + 600)) {
                  lVar33 = 1L << ((byte)lVar33 & 0x3f);
                  goto LAB_0046d83f;
                }
                lVar33 = lVar33 + 1;
              } while (iVar32 != lVar33);
            }
            lVar33 = 0;
LAB_0046d83f:
            *(long *)(uVar39 + 8) = lVar33;
            uVar23 = 0;
            if ((*(byte *)(uVar47 - 0x34) & 10) != 0) {
              uVar23 = uVar50;
            }
            if (*(char *)(*(long *)(uVar47 - 0x50) + 0x3f) == '\x01') {
              if (uVar47 < uVar37) {
                uVar29 = 0;
                uVar43 = uVar47;
LAB_0046db91:
                uVar44 = uVar43;
                if (uVar29 != 0) goto LAB_0046dbf0;
                do {
                  while( true ) {
                    uVar29 = 0;
                    uVar44 = uVar43;
                    if ((*(byte *)(uVar43 + 0x3c) & 10) == 0) break;
LAB_0046dbf0:
                    while( true ) {
                      if (0 < iVar32) goto LAB_0046dbf4;
                      uVar43 = uVar44 + 0x70;
                      if (uVar37 <= uVar43) goto LAB_0046dba7;
                      if (uVar29 == 0) break;
                      uVar44 = uVar44 + 0xe0;
                      if (uVar37 <= uVar44) goto LAB_0046dba7;
                    }
                  }
                  uVar43 = uVar43 + 0x70;
                } while (uVar43 < uVar37);
              }
LAB_0046dba7:
              iVar14 = whereLoopAddVirtual(local_118,uVar23);
            }
            else {
              iVar14 = whereLoopAddBtree(local_118,uVar23);
            }
            if (iVar14 == 0) {
              if (*(char *)(local_118._8_8_ + 0x11) == '\0') {
                uVar50 = uVar50 | *(ulong *)(uVar39 + 8);
              }
              else {
                iVar14 = whereLoopAddOr(local_118,uVar23);
                uVar50 = uVar50 | *(ulong *)(uVar39 + 8);
                if (iVar14 != 0) goto LAB_0046d87e;
              }
              if (*(char *)(lVar45 + 99) != '\0') goto LAB_0046d655;
            }
            else {
              uVar50 = uVar50 | *(ulong *)(uVar39 + 8);
LAB_0046d87e:
              if (iVar14 != 0x65) {
                if (*(long *)(uVar39 + 0x38) != lVar36) goto LAB_0046d673;
                whereLoopClearUnion(lVar45,uVar39);
                *(long *)(uVar39 + 0x38) = lVar36;
                *(undefined2 *)(uVar39 + 0x2c) = 0;
                *(undefined2 *)(uVar39 + 0x30) = 3;
                *(undefined4 *)(uVar39 + 0x28) = 0;
                goto LAB_0046d6bf;
              }
              sqlite3_log(0x1c,"abbreviated query algorithm search");
            }
            if (uVar37 <= uVar47) goto LAB_0046d655;
            cVar48 = cVar48 + '\x01';
            uVar47 = uVar47 + 0x70;
            iVar14 = local_f8._12_4_;
          } while( true );
        }
        goto LAB_0046d8c7;
      }
      uVar18 = *(undefined4 *)(lVar33 + 0x48);
      puVar49 = (undefined8 *)(local_118._0_8_ + 0x68);
      uVar10 = local_108._8_8_;
      *(undefined4 *)(local_108._8_8_ + 0x28) = 0;
      *(undefined2 *)(local_108._8_8_ + 0x2e) = 0;
      local_60 = 0xffff;
      local_97 = 0x101;
      local_98 = 0;
      local_94 = 0x82;
      local_a8 = (undefined1  [16])0x0;
      local_b8 = puVar49;
      puStack_b0 = puVar49;
      local_8c = uVar18;
      lVar45 = whereScanNext(&local_b8);
      if (lVar45 != 0) {
        do {
          if (*(long *)(lVar45 + 0x28) == 0) {
            *(undefined4 *)(uVar10 + 0x28) = 0x1101;
            **(long **)(uVar10 + 0x38) = lVar45;
            uVar28 = 0x1101;
            *(undefined2 *)(uVar10 + 0x2c) = 1;
            *(undefined2 *)(uVar10 + 0x18) = 1;
            *(undefined2 *)(uVar10 + 0x14) = 0x21;
            bVar31 = local_97._1_1_;
            goto LAB_0046ef1e;
          }
          lVar45 = whereScanNext(&local_b8);
        } while (lVar45 != 0);
      }
      lVar36 = *(long *)(lVar36 + 0x10);
      bVar31 = local_97._1_1_;
      if (lVar36 == 0) {
        uVar28 = *(uint *)(uVar10 + 0x28);
      }
      else {
        do {
          if (((*(char *)(lVar36 + 0x62) != '\0') && (*(long *)(lVar36 + 0x48) == 0)) &&
             (*(ushort *)(lVar36 + 0x5e) < 4)) {
            bVar2 = *(byte *)(lVar36 + 99);
            if (*(ushort *)(lVar36 + 0x5e) == 0) {
              uVar46 = 0;
            }
            else {
              uVar37 = 0;
              do {
                local_97 = CONCAT11(bVar31,(undefined1)local_97);
                uVar28 = (uint)uVar37;
                lVar45 = whereScanInit(&local_b8,puVar49,uVar18,uVar37 & 0xffffffff,
                                       (-(uint)((bVar2 & 8) == 0) & 0xffffff80) + 0x82,lVar36);
                bVar31 = local_97._1_1_;
                while( true ) {
                  if (lVar45 == 0) {
                    uVar4 = *(ushort *)(lVar36 + 0x5e);
                    goto LAB_0046f6f1;
                  }
                  if (*(long *)(lVar45 + 0x28) == 0) break;
                  local_97 = CONCAT11(bVar31,(undefined1)local_97);
                  lVar45 = whereScanNext(&local_b8);
                  bVar31 = local_97._1_1_;
                }
                *(long *)(*(long *)(uVar10 + 0x38) + uVar37 * 8) = lVar45;
                uVar4 = *(ushort *)(lVar36 + 0x5e);
                uVar37 = uVar37 + 1;
              } while ((int)uVar37 < (int)(uint)uVar4);
              uVar28 = uVar28 + 1;
LAB_0046f6f1:
              if (uVar4 != uVar28) goto LAB_0046f611;
              uVar46 = (undefined2)uVar28;
              bVar2 = *(byte *)(lVar36 + 99);
            }
            *(undefined4 *)(uVar10 + 0x28) = 0x1201;
            if (((bVar2 & 0x20) != 0) ||
               (uVar28 = 0x1201, (*(ulong *)(lVar33 + 0x60) & *(ulong *)(lVar36 + 0x68)) == 0)) {
              *(undefined4 *)(uVar10 + 0x28) = 0x1241;
              uVar28 = 0x1241;
            }
            *(undefined2 *)(uVar10 + 0x2c) = uVar46;
            *(undefined2 *)(uVar10 + 0x18) = uVar46;
            *(long *)(uVar10 + 0x20) = lVar36;
            *(undefined2 *)(uVar10 + 0x14) = 0x27;
            goto LAB_0046ef1e;
          }
LAB_0046f611:
          lVar36 = *(long *)(lVar36 + 0x28);
        } while (lVar36 != 0);
        uVar28 = *(uint *)(uVar10 + 0x28);
      }
      if (uVar28 == 0) {
        lVar33 = *(long *)(local_118._0_8_ + 8);
        puVar49 = (undefined8 *)local_118._0_8_;
        goto LAB_0046d74b;
      }
LAB_0046ef1e:
      *(undefined2 *)(uVar10 + 0x16) = 1;
      puVar9 = *(undefined4 **)(uVar39 + 0x10);
      *(undefined8 *)(uVar39 + 0x3a8) = uVar10;
      *(undefined8 *)(uVar10 + 8) = 1;
      *(undefined4 *)(uVar39 + 0x35c) = uVar18;
      *(undefined2 *)(uVar39 + 0x46) = 1;
      if (puVar9 != (undefined4 *)0x0) {
        *(char *)(uVar39 + 0x41) = (char)*puVar9;
      }
      if ((*(byte *)(uVar39 + 0x3d) & 1) != 0) {
        *(undefined1 *)(uVar39 + 0x43) = 1;
      }
      if (1 < bVar31) {
        *(uint *)(uVar10 + 0x28) = uVar28 | 0x200000;
      }
LAB_0046d950:
      if (plVar19[2] == 0) {
LAB_0046de95:
        if ((*(byte *)(lVar6 + 0x31) & 0x10) != 0) {
          plVar19[0xc] = -1;
        }
      }
      if (((int)param_1[6] != 0) || (*(char *)(lVar6 + 99) != '\0')) goto LAB_0046d6bf;
      bVar31 = *(byte *)(plVar19 + 8);
      local_1e8 = 0xffffffffffffffff;
      if ((1 < bVar31) &&
         (((param_5 != (int *)0x0 && ((param_6 & 0x400) == 0)) &&
          ((*(byte *)(lVar6 + 0x5d) & 1) == 0)))) {
        if (*param_5 < 1) {
          uVar37 = 0;
        }
        else {
          plVar34 = (long *)(param_5 + 2);
          uVar37 = 0;
          plVar21 = plVar34 + (long)*param_5 * 3;
          do {
            if (*plVar34 != 0) {
              uVar47 = sqlite3WhereExprUsageNN(plVar19 + 0x4a);
              uVar37 = uVar37 | uVar47;
            }
            plVar34 = plVar34 + 3;
          } while (plVar21 != plVar34);
        }
        if ((int *)local_108._0_8_ != (int *)0x0) {
          if (*(int *)local_108._0_8_ < 1) {
            uVar47 = 0;
          }
          else {
            plVar34 = (long *)(local_108._0_8_ + 8);
            uVar47 = 0;
            plVar21 = plVar34 + (long)*(int *)local_108._0_8_ * 3;
            do {
              if (*plVar34 != 0) {
                uVar50 = sqlite3WhereExprUsageNN(plVar19 + 0x4a);
                uVar47 = uVar47 | uVar50;
              }
              plVar34 = plVar34 + 3;
            } while (plVar34 != plVar21);
          }
          uVar37 = uVar37 | uVar47;
        }
        local_1e8 = 0xffffffffffffffff;
        uVar47 = (ulong)(bVar31 - 1);
        plVar21 = plVar19 + (ulong)bVar31 * 0xc + 0x5f;
        do {
          lVar33 = plVar19[uVar47 * 0xc + 0x75];
          if ((((*(byte *)(plVar19[1] + 0x44 + (ulong)*(byte *)(lVar33 + 0x10) * 0x70) & 8) != 0) &&
              (((ushort)local_16c != 0 || ((*(byte *)(lVar33 + 0x29) & 0x10) != 0)))) &&
             (uVar50 = *(ulong *)(lVar33 + 8), (uVar50 & uVar37) == 0)) {
            plVar34 = *(long **)(local_118._8_8_ + 0x20);
            plVar38 = plVar34 + (long)*(int *)(local_118._8_8_ + 0x14) * 7;
            if (plVar34 < plVar38) {
              plVar20 = plVar34;
              do {
                if (((uVar50 & plVar20[6]) != 0) &&
                   (((*(byte *)(*plVar20 + 4) & 1) == 0 ||
                    (*(int *)(*plVar20 + 0x34) !=
                     *(int *)(plVar19[1] + (ulong)*(byte *)(lVar33 + 0x10) * 0x70 + 0x48))))) {
                  if (plVar20 < plVar38) goto LAB_0046da71;
                  break;
                }
                plVar20 = plVar20 + 7;
              } while (plVar20 < plVar38);
              do {
                if ((uVar50 & plVar34[6]) != 0) {
                  *(ushort *)((long)plVar34 + 0x12U) = *(ushort *)((long)plVar34 + 0x12U) | 4;
                }
                plVar34 = plVar34 + 7;
              } while (plVar34 < plVar38);
            }
            local_1e8 = local_1e8 & ~uVar50;
            bVar31 = *(byte *)(plVar19 + 8);
            iVar14 = (int)uVar47;
            if (bVar31 - 1 != iVar14) {
              plVar21 = memmove(plVar21,plVar19 + (ulong)(iVar14 + 1) * 0xc + 0x6b,
                                (long)(int)(((bVar31 - 1) - iVar14) * 0x60));
              bVar31 = *(byte *)(plVar19 + 8);
            }
            local_170 = local_170 + -1;
            *(byte *)(plVar19 + 8) = bVar31 - 1;
          }
LAB_0046da71:
          uVar47 = uVar47 - 1;
          plVar21 = plVar21 + -0xc;
        } while ((int)uVar47 != 0);
      }
      *(int *)(*plVar19 + 0xb8) = *(int *)(*plVar19 + 0xb8) + (int)*(short *)((long)plVar19 + 0x46);
      bVar31 = 0;
      if ((param_6 & 4) != 0) {
        uVar28 = *(uint *)(plVar19[0x75] + 0x28);
        if ((uVar28 & 0x1000) == 0) {
          if ((((param_6 & 8) == 0) ||
              (lVar33 = *(long *)(param_2 + 10), *(char *)(lVar33 + 0x3f) == '\x01')) ||
             (((uVar28 & 0x2000) != 0 && ((param_6 & 0x10) == 0)))) goto LAB_0046defc;
          uVar25 = 2;
        }
        else {
          uVar25 = 1;
          lVar33 = *(long *)(param_2 + 10);
        }
        *(undefined1 *)((long)plVar19 + 0x42) = uVar25;
        if (((*(byte *)(lVar33 + 0x30) & 0x80) == 0) && ((uVar28 & 0x40) != 0)) {
          *(uint *)(plVar19[0x75] + 0x28) = uVar28 & 0xffffffbf;
          bVar31 = ((byte)(param_6 >> 3) & 1) * '\b';
        }
      }
LAB_0046defc:
      if (local_170 < 1) {
        uVar18 = *(undefined4 *)(lVar7 + 0x98);
        *(undefined4 *)(plVar19 + 9) = uVar18;
        if (*(char *)(lVar6 + 99) == '\0') goto LAB_0046eaed;
      }
      else {
        bVar2 = (byte)((param_6 & 0x20) >> 5);
        plVar21 = __s;
        do {
          uVar37 = (ulong)*(byte *)((long)plVar21 + 0x34);
          lVar33 = *(long *)(param_2 + uVar37 * 0x1c + 10);
          lVar36 = *(long *)(lVar33 + 0x60);
          if (lVar36 == 0) {
            iVar14 = -0x8000;
          }
          else if (lVar36 == *(long *)(*(long *)(lVar6 + 0x20) + 0x18)) {
            iVar14 = 0;
          }
          else {
            iVar14 = 0;
            plVar34 = (long *)(*(long *)(lVar6 + 0x20) + 0x38);
            do {
              iVar14 = iVar14 + 1;
              lVar45 = *plVar34;
              plVar34 = plVar34 + 4;
            } while (lVar36 != lVar45);
          }
          lVar36 = plVar21[10];
          uVar26 = *(uint *)(lVar33 + 0x30);
          uVar28 = *(uint *)(lVar36 + 0x28);
          if (((uVar26 & 0x4000) == 0) && (*(char *)(lVar33 + 0x3f) != '\x02')) {
            if ((uVar28 & 0x400) != 0) {
              for (plVar34 = *(long **)(lVar33 + 0x50);
                  (plVar34 != (long *)0x0 && (lVar6 != *plVar34)); plVar34 = (long *)plVar34[5]) {
              }
              sqlite3VdbeAddOp4(lVar7,0xab,param_2[uVar37 * 0x1c + 0x12],0,0,plVar34,
                                0xfffffffffffffff4);
              uVar28 = *(uint *)(lVar36 + 0x28);
              goto LAB_0046e080;
            }
            if (*(char *)(lVar33 + 0x3f) == '\x01') goto LAB_0046e080;
            if (((uVar28 & 0x40) == 0) && (bVar2 != 1)) {
              iVar32 = param_2[uVar37 * 0x1c + 0x12];
              if (*(char *)((long)plVar19 + 0x42) != '\0') {
                *(int *)(plVar19 + 5) = iVar32;
              }
              sqlite3OpenTable(param_1,iVar32,iVar14);
              if (((*(char *)((long)plVar19 + 0x42) == '\0') && (*(short *)(lVar33 + 0x36) < 0x40))
                 && ((*(uint *)(lVar33 + 0x30) & 0xe0) == 0)) {
                uVar47 = *(ulong *)(param_2 + uVar37 * 0x1c + 0x18);
                lVar45 = 0x3f;
                if (uVar47 != 0) {
                  for (; uVar47 >> lVar45 == 0; lVar45 = lVar45 + -1) {
                  }
                }
                iVar32 = 0;
                if (uVar47 != 0) {
                  iVar32 = (int)lVar45 + 1;
                }
                sqlite3VdbeChangeP4(lVar7,0xffffffff,(long)iVar32);
              }
              uVar28 = *(uint *)(lVar36 + 0x28);
              if (0 < *(int *)(lVar7 + 0x98)) {
                *(ushort *)
                 (*(long *)(lVar7 + 0x90) + ((long)*(int *)(lVar7 + 0x98) * 3 + -3) * 8 + 2) =
                     (ushort)bVar31;
              }
              goto LAB_0046e080;
            }
            if (iVar14 != 1) {
              if (*(char *)(*(long *)((long)iVar14 * 0x20 + *(long *)(*param_1 + 0x20) + 8) + 0x11)
                  != '\0') {
                lockTable(param_1,iVar14,*(undefined4 *)(lVar33 + 0x28));
                uVar28 = *(uint *)(lVar36 + 0x28);
              }
              goto LAB_0046e080;
            }
            if ((uVar28 & 0x200) != 0) goto LAB_0046e08e;
LAB_0046e112:
            plVar34 = (long *)param_1[0x14];
            if ((long *)param_1[0x14] == (long *)0x0) {
              plVar34 = param_1;
            }
            uVar28 = 1 << ((byte)iVar14 & 0x1f);
            if (((*(uint *)((long)plVar34 + 0x74) & uVar28) == 0) &&
               (*(uint *)((long)plVar34 + 0x74) = *(uint *)((long)plVar34 + 0x74) | uVar28,
               iVar14 == 1)) {
              sqlite3OpenTempDatabase();
            }
          }
          else {
LAB_0046e080:
            if ((uVar28 & 0x200) != 0) {
              uVar26 = *(uint *)(lVar33 + 0x30);
LAB_0046e08e:
              lVar33 = *(long *)(lVar36 + 0x20);
              iVar32 = param_7;
              if (((uVar26 & 0x80) == 0) || ((*(byte *)(lVar33 + 99) & 3) != 2)) {
                if (*(char *)((long)plVar19 + 0x42) == '\0') {
                  if ((param_7 != 0 & bVar2) == 0) goto LAB_0046e0c1;
                  uVar39 = 99;
                }
                else {
LAB_0046ed0b:
                  lVar45 = *(long *)(*(long *)(param_2 + uVar37 * 0x1c + 10) + 0x10);
                  if ((lVar33 != lVar45) && (lVar45 != 0)) {
                    do {
                      lVar45 = *(long *)(lVar45 + 0x28);
                      iVar32 = iVar32 + 1;
                      if (lVar45 == 0) break;
                    } while (lVar33 != lVar45);
                  }
                  uVar39 = 0x65;
                  *(int *)((long)plVar19 + 0x2c) = iVar32;
                }
              }
              else {
                if ((param_6 & 0x20) != 0) {
                  *(undefined4 *)(plVar21 + 1) = *(undefined4 *)((long)plVar21 + 4);
                  goto LAB_0046e10e;
                }
                if (*(char *)((long)plVar19 + 0x42) != '\0') goto LAB_0046ed0b;
LAB_0046e0c1:
                iVar32 = *(int *)((long)param_1 + 0x34);
                uVar39 = 100;
                *(int *)((long)param_1 + 0x34) = iVar32 + 1;
              }
              *(int *)(plVar21 + 1) = iVar32;
              sqlite3VdbeAddOp3(lVar7,uVar39);
              sqlite3VdbeSetP4KeyInfo(param_1,lVar33);
              if (((((*(uint *)(lVar36 + 0x28) & 0xf) != 0) &&
                   ((*(uint *)(lVar36 + 0x28) & 0x188002) == 0)) &&
                  ((*(byte *)((long)plVar19 + 0x3c) & 1) == 0)) &&
                 ((*(char *)((long)plVar19 + 0x43) != '\x02' && (0 < *(int *)(lVar7 + 0x98))))) {
                *(undefined2 *)
                 (*(long *)(lVar7 + 0x90) + ((long)*(int *)(lVar7 + 0x98) * 3 + -3) * 8 + 2) = 2;
              }
            }
LAB_0046e10e:
            if (-1 < iVar14) goto LAB_0046e112;
          }
          plVar21 = plVar21 + 0xc;
        } while (plVar21 != plVar19 + (long)local_170 * 0xc + 0x6b);
        *(undefined4 *)(plVar19 + 9) = *(undefined4 *)(lVar7 + 0x98);
        if (*(char *)(lVar6 + 99) == '\0') {
          iVar14 = 0;
          do {
            if ((int)param_1[6] != 0) goto LAB_0046d6bf;
            plVar21 = (long *)__s[10];
            if ((*(byte *)((long)plVar21 + 0x29) & 0x40) != 0) {
              uVar37 = (ulong)*(byte *)((long)__s + 0x34);
              plVar34 = (long *)param_1[2];
              iVar32 = (int)plVar34[0x13];
              if (iVar32 < *(int *)((long)plVar34 + 0x9c)) {
                *(int *)(plVar34 + 0x13) = iVar32 + 1;
                lVar36 = (long)iVar32;
                lVar33 = plVar34[0x12];
                *(undefined8 *)(lVar33 + lVar36 * 0x18) = 0x11;
                *(undefined8 *)(lVar33 + 8 + lVar36 * 0x18) = 0;
                *(undefined8 *)(lVar33 + 0x10 + lVar36 * 0x18) = 0;
              }
              else {
                iVar32 = growOp3(plVar34,0x11,0);
                plVar21 = (long *)__s[10];
              }
              puVar49 = *(undefined8 **)(param_2 + uVar37 * 0x1c + 10);
              plVar38 = (long *)plVar19[0x11];
              plVar20 = plVar38 + (long)*(int *)((long)plVar19 + 0x7c) * 7;
              if (plVar38 < plVar20) {
                bVar51 = false;
                local_1d8 = 0;
                uVar50 = 0;
                local_180 = 0;
                do {
                  while( true ) {
                    auVar11 = local_c8;
                    if (((*plVar21 == 0) && ((*(byte *)((long)plVar38 + 0x12) & 2) == 0)) &&
                       (lVar33 = *plVar38, (*(byte *)(lVar33 + 4) & 1) == 0)) {
                      local_c8._4_2_ = 3;
                      auVar12 = local_c8;
                      local_e8._8_8_ = exprNodeIsConstant;
                      local_d8._0_8_ = sqlite3SelectWalkFail;
                      local_c8._12_4_ = auVar11._12_4_;
                      local_c8._0_8_ = auVar12._0_8_;
                      local_c8._8_4_ = param_2[uVar37 * 0x1c + 0x12];
                      walkExpr(local_e8);
                      if (local_c8._4_2_ != 0) {
                        uVar39 = exprDup(*param_1,lVar33,0,0);
                        local_180 = sqlite3ExprAnd(param_1,local_180,uVar39);
                      }
                    }
                    iVar15 = termCanDriveIndex_isra_0
                                       (plVar38,*(undefined8 *)(param_2 + uVar37 * 0x1c + 10),
                                        (char)param_2[uVar37 * 0x1c + 0x11],
                                        param_2[uVar37 * 0x1c + 0x12],local_1e8);
                    if (iVar15 != 0) break;
LAB_0046e2d9:
                    plVar38 = plVar38 + 7;
                    if (plVar20 <= plVar38) goto LAB_0046e3de;
                  }
                  uVar47 = 0x8000000000000000;
                  if ((int)plVar38[4] < 0x40) {
                    uVar47 = 1L << ((byte)plVar38[4] & 0x3f);
                  }
                  if (!bVar51) {
                    sqlite3_log(0x11c,"automatic index on %s(%s)",*puVar49);
                  }
                  bVar51 = true;
                  if ((local_1d8 & uVar47) != 0) goto LAB_0046e2d9;
                  bVar51 = true;
                  iVar15 = whereLoopResize(*param_1,plVar21);
                  if (iVar15 != 0) goto LAB_0046ea50;
                  local_1d8 = local_1d8 | uVar47;
                  *(long **)(plVar21[7] + uVar50 * 8) = plVar38;
                  plVar38 = plVar38 + 7;
                  uVar50 = (ulong)((int)uVar50 + 1);
                } while (plVar38 < plVar20);
LAB_0046e3de:
                uVar50 = uVar50 & 0xffffffff;
                uVar47 = ~local_1d8 | 0x8000000000000000;
              }
              else {
                local_180 = 0;
                uVar50 = 0;
                uVar47 = 0xffffffffffffffff;
              }
              uVar28 = (uint)uVar50;
              *(short *)((long)plVar21 + 0x2c) = (short)uVar50;
              *(short *)(plVar21 + 3) = (short)uVar50;
              *(undefined4 *)(plVar21 + 5) = 0x4241;
              sVar3 = *(short *)((long)puVar49 + 0x36);
              uVar47 = uVar47 & *(ulong *)(param_2 + uVar37 * 0x1c + 0x18);
              sVar13 = 0x3f;
              if (sVar3 < 0x40) {
                sVar13 = sVar3;
              }
              if (0 < sVar3) {
                uVar26 = 0;
                do {
                  bVar31 = (byte)uVar26;
                  uVar26 = uVar26 + 1;
                  uVar28 = (int)uVar50 + ((uint)(uVar47 >> (bVar31 & 0x3f)) & 1);
                  uVar50 = (ulong)uVar28;
                } while ((int)sVar13 != uVar26);
              }
              if ((long)*(ulong *)(param_2 + uVar37 * 0x1c + 0x18) < 0) {
                uVar28 = (uVar28 - 0x3f) + (int)sVar3;
              }
              puVar22 = (undefined8 *)
                        sqlite3AllocateIndexObject(*param_1,(int)(short)((short)uVar28 + 1),0);
              if (puVar22 != (undefined8 *)0x0) {
                plVar21[4] = (long)puVar22;
                *puVar22 = "auto-index";
                puVar22[3] = puVar49;
                iVar15 = 0;
                plVar38 = (long *)plVar19[0x11];
                if (plVar38 < plVar20) {
                  uVar50 = 0;
LAB_0046e56d:
                  do {
                    iVar16 = termCanDriveIndex_isra_0
                                       (plVar38,*(undefined8 *)(param_2 + uVar37 * 0x1c + 10),
                                        (char)param_2[uVar37 * 0x1c + 0x11],
                                        param_2[uVar37 * 0x1c + 0x12],local_1e8);
                    if (iVar16 != 0) {
                      lVar33 = plVar38[4];
                      uVar23 = 0x8000000000000000;
                      if ((int)lVar33 < 0x40) {
                        uVar23 = 1L << ((byte)lVar33 & 0x3f);
                      }
                      if ((uVar23 & uVar50) == 0) {
                        uVar50 = uVar50 | uVar23;
                        lVar36 = *plVar38;
                        lVar45 = (long)iVar15;
                        bVar31 = *(byte *)(lVar36 + 5);
                        *(short *)(puVar22[1] + lVar45 * 2) = (short)lVar33;
                        if ((bVar31 & 2) == 0) {
                          puVar24 = (undefined8 *)
                                    sqlite3BinaryCompareCollSeq
                                              (param_1,*(undefined8 *)(lVar36 + 0x10),
                                               *(undefined8 *)(lVar36 + 0x18));
                        }
                        else {
                          puVar24 = (undefined8 *)
                                    sqlite3BinaryCompareCollSeq
                                              (param_1,*(undefined8 *)(lVar36 + 0x18),
                                               *(undefined8 *)(lVar36 + 0x10));
                        }
                        pcVar30 = "BINARY";
                        if (puVar24 != (undefined8 *)0x0) {
                          pcVar30 = (char *)*puVar24;
                        }
                        plVar38 = plVar38 + 7;
                        iVar15 = iVar15 + 1;
                        *(char **)(puVar22[8] + lVar45 * 8) = pcVar30;
                        if (plVar20 <= plVar38) break;
                        goto LAB_0046e56d;
                      }
                    }
                    plVar38 = plVar38 + 7;
                  } while (plVar38 < plVar20);
                  lVar33 = (long)iVar15 * 2;
                  lVar36 = (long)iVar15 << 3;
                }
                else {
                  lVar36 = 0;
                  lVar33 = 0;
                }
                if (sVar3 < 1) {
                  lVar45 = puVar22[1];
                  lVar41 = puVar22[8];
                }
                else {
                  uVar50 = 0;
                  lVar45 = puVar22[1];
                  lVar41 = puVar22[8];
                  do {
                    if ((uVar47 >> (uVar50 & 0x3f) & 1) != 0) {
                      lVar33 = (long)iVar15;
                      iVar15 = iVar15 + 1;
                      *(short *)(lVar45 + lVar33 * 2) = (short)uVar50;
                      *(char **)(lVar41 + lVar33 * 8) = "BINARY";
                    }
                    uVar26 = (int)uVar50 + 1;
                    uVar50 = (ulong)uVar26;
                  } while ((int)sVar13 != uVar26);
                  lVar33 = (long)iVar15 * 2;
                  lVar36 = (long)iVar15 << 3;
                }
                if ((*(long *)(param_2 + uVar37 * 0x1c + 0x18) < 0) &&
                   (0x3f < *(short *)((long)puVar49 + 0x36))) {
                  iVar16 = 0x3f;
                  lVar33 = (long)iVar15;
                  do {
                    lVar36 = lVar33;
                    *(short *)(lVar45 + lVar36 * 2) = (short)iVar16;
                    sVar3 = *(short *)((long)puVar49 + 0x36);
                    iVar16 = iVar16 + 1;
                    *(char **)(lVar41 + lVar36 * 8) = "BINARY";
                    lVar33 = lVar36 + 1;
                  } while (iVar16 < sVar3);
                  iVar15 = (int)lVar36 + 1;
                  lVar33 = (long)iVar15 * 2;
                  lVar36 = (long)iVar15 << 3;
                }
                *(undefined2 *)(lVar45 + lVar33) = 0xffff;
                *(char **)(lVar41 + lVar36) = "BINARY";
                iVar16 = *(int *)((long)param_1 + 0x34);
                *(int *)((long)param_1 + 0x34) = iVar16 + 1;
                *(int *)(__s + 1) = iVar16;
                sqlite3VdbeAddOp3(plVar34,0x72,iVar16,uVar28 + 1,0);
                sqlite3VdbeSetP4KeyInfo(param_1,puVar22);
                uVar37 = (ulong)*(byte *)((long)__s + 0x34);
                iVar16 = (int)plVar34[0x13];
                lVar33 = *(long *)(plVar19[0xd] + 8);
                lVar36 = uVar37 * 0x70 + lVar33;
                if ((*(byte *)(lVar36 + 0x45) & 0x10) == 0) {
                  uVar18 = *(undefined4 *)((long)__s + 4);
                  if (iVar16 < *(int *)((long)plVar34 + 0x9c)) {
                    *(int *)(plVar34 + 0x13) = iVar16 + 1;
                    lVar45 = (long)iVar16;
                    iVar35 = 0;
                    lVar36 = plVar34[0x12];
                    *(undefined4 *)(lVar36 + 4 + lVar45 * 0x18) = uVar18;
                    *(undefined8 *)(lVar36 + 8 + lVar45 * 0x18) = 0;
                    *(undefined8 *)(lVar36 + 0x10 + lVar45 * 0x18) = 0;
                    *(undefined4 *)(lVar36 + lVar45 * 0x18) = 0x26;
                  }
                  else {
                    iVar35 = 0;
                    iVar16 = growOp3(plVar34,0x26,uVar18,0,0);
                  }
                }
                else {
                  uVar18 = *(undefined4 *)(lVar36 + 0x3c);
                  if (iVar16 < *(int *)((long)plVar34 + 0x9c)) {
                    *(int *)(plVar34 + 0x13) = iVar16 + 1;
                    lVar45 = (long)iVar16;
                    lVar36 = plVar34[0x12];
                    *(undefined8 *)(lVar36 + lVar45 * 0x18) = 0x46;
                    *(undefined8 *)(lVar36 + 8 + lVar45 * 0x18) = 0;
                    *(undefined8 *)(lVar36 + 0x10 + lVar45 * 0x18) = 0;
                  }
                  else {
                    iVar16 = growOp3(plVar34,0x46,0,0,0);
                  }
                  sqlite3VdbeAddOp3(plVar34,0xd,uVar18,0,
                                    *(undefined4 *)(lVar33 + 0x38 + uVar37 * 0x70));
                  iVar42 = (int)plVar34[0x13];
                  iVar35 = iVar16;
                  if (iVar42 < *(int *)((long)plVar34 + 0x9c)) {
                    *(int *)(plVar34 + 0x13) = iVar42 + 1;
                    lVar45 = (long)iVar42;
                    lVar36 = plVar34[0x12];
                    *(undefined4 *)(lVar36 + 4 + lVar45 * 0x18) = uVar18;
                    *(undefined8 *)(lVar36 + 8 + lVar45 * 0x18) = 0;
                    *(undefined8 *)(lVar36 + 0x10 + lVar45 * 0x18) = 0;
                    *(undefined4 *)(lVar36 + lVar45 * 0x18) = 0xe;
                    iVar16 = iVar42;
                  }
                  else {
                    iVar16 = growOp3(plVar34,0xe,uVar18,0,0);
                  }
                }
                local_16c = 0;
                if (local_180 != 0) {
                  local_16c = *(int *)((long)param_1 + 0x44) - 1;
                  *(uint *)((long)param_1 + 0x44) = local_16c;
                  sqlite3ExprIfFalse(param_1,local_180,local_16c,0x10);
                  *(uint *)(plVar21 + 5) = *(uint *)(plVar21 + 5) | 0x20000;
                }
                if (*(char *)((long)param_1 + 0x1f) == '\0') {
                  iVar42 = (int)param_1[7] + 1;
                  *(int *)(param_1 + 7) = iVar42;
                }
                else {
                  bVar31 = *(char *)((long)param_1 + 0x1f) - 1;
                  *(byte *)((long)param_1 + 0x1f) = bVar31;
                  iVar42 = *(int *)((long)param_1 + (ulong)bVar31 * 4 + 200);
                }
                iVar17 = sqlite3GenerateIndexKey
                                   (param_1,puVar22,*(undefined4 *)((long)__s + 4),iVar42,0,0,0,0);
                sqlite3VdbeAddOp3(plVar34,0x88,(int)__s[1],iVar42,0);
                iVar5 = (int)plVar34[0x13];
                if (0 < iVar5) {
                  *(undefined2 *)(plVar34[0x12] + ((long)iVar5 * 3 + -3) * 8 + 2) = 0x10;
                }
                if (local_180 != 0) {
                  lVar36 = plVar34[3];
                  if (*(int *)(lVar36 + 0x44) + *(int *)(lVar36 + 0x48) < 0) {
                    resizeResolveLabel(lVar36,plVar34);
                  }
                  else {
                    *(int *)(*(long *)(lVar36 + 0x50) + (long)(int)~local_16c * 4) = iVar5;
                  }
                }
                uVar18 = *(undefined4 *)((long)__s + 4);
                if ((*(byte *)(lVar33 + 0x45 + uVar37 * 0x70) & 0x10) == 0) {
                  sqlite3VdbeAddOp3(plVar34,5,uVar18,iVar16 + 1,0);
                  iVar15 = (int)plVar34[0x13];
                  if (0 < iVar15) {
                    *(undefined2 *)(plVar34[0x12] + ((long)iVar15 * 3 + -3) * 8 + 2) = 3;
                  }
                }
                else {
                  if (iVar35 < 0) {
                    iVar35 = (int)plVar34[0x13] + -1;
                  }
                  puVar27 = &dummy_68;
                  if (*(char *)(*plVar34 + 99) == '\0') {
                    puVar27 = (undefined1 *)(plVar34[0x12] + (long)iVar35 * 0x18);
                  }
                  *(int *)(puVar27 + 8) = iVar17 + iVar15;
                  lVar33 = uVar37 * 0x70 + lVar33;
                  translateColumnToCopy_isra_0
                            (*param_1,param_1[2],iVar16,uVar18,*(undefined4 *)(lVar33 + 0x40),
                             (int)__s[1]);
                  sqlite3VdbeGoto_isra_0(plVar34,iVar16);
                  pbVar1 = (byte *)(lVar33 + 0x45);
                  *pbVar1 = *pbVar1 & 0xef;
                  iVar15 = (int)plVar34[0x13];
                }
                if (iVar16 < 0) {
                  iVar16 = iVar15 + -1;
                }
                cVar48 = *(char *)(*plVar34 + 99);
                if (cVar48 == '\0') {
                  lVar33 = plVar34[0x12];
                  *(int *)(lVar33 + 8 + (long)iVar16 * 0x18) = iVar15;
                  if (iVar42 != 0) {
                    bVar31 = *(byte *)((long)param_1 + 0x1f);
                    if (bVar31 < 8) goto LAB_0046ea0e;
                  }
                  iVar16 = iVar15 + -1;
                  if (-1 < iVar32) {
                    iVar16 = iVar32;
                  }
LAB_0046ea40:
                  puVar27 = (undefined1 *)(lVar33 + (long)iVar16 * 0x18);
                }
                else {
                  DAT_004db508 = iVar15;
                  if ((iVar42 != 0) && (bVar31 = *(byte *)((long)param_1 + 0x1f), bVar31 < 8)) {
LAB_0046ea0e:
                    *(byte *)((long)param_1 + 0x1f) = bVar31 + 1;
                    *(int *)((long)param_1 + (ulong)bVar31 * 4 + 200) = iVar42;
                    iVar16 = iVar15 + -1;
                    if (-1 < iVar32) {
                      iVar16 = iVar32;
                    }
                    if (cVar48 == '\0') {
                      lVar33 = plVar34[0x12];
                      goto LAB_0046ea40;
                    }
                  }
                  puVar27 = &dummy_68;
                }
                *(int *)(puVar27 + 8) = iVar15;
              }
LAB_0046ea50:
              if (local_180 != 0) {
                sqlite3ExprDeleteNN(*param_1);
              }
              if (*(char *)(lVar6 + 99) != '\0') goto LAB_0046d6bf;
            }
            sqlite3WhereExplainOneScan_isra_0(param_1,param_2,__s,param_6);
            iVar32 = iVar14 + 1;
            *(undefined4 *)(__s + 4) = *(undefined4 *)(lVar7 + 0x98);
            local_1e8 = sqlite3WhereCodeOneLoopStart(param_1,lVar7,plVar19,iVar14,__s,local_1e8);
            *(int *)(plVar19 + 6) = (int)__s[3];
            __s = __s + 0xc;
            iVar14 = iVar32;
          } while (local_170 != iVar32);
          uVar18 = *(undefined4 *)(lVar7 + 0x98);
LAB_0046eaed:
          *(undefined4 *)((long)plVar19 + 0x4c) = uVar18;
          goto LAB_0046d6ee;
        }
      }
LAB_0046d6bf:
      whereUndoExprMods(plVar19);
      *(int *)(param_1 + 0x17) = (int)plVar19[7];
      whereInfoFree(lVar6,plVar19);
    }
    else if (plVar19 != (long *)0x0) {
      sqlite3DbFreeNN(lVar6,plVar19);
    }
  }
  else {
    sqlite3ErrorMsg(param_1,"at most %d tables in a join",0x40);
  }
  plVar19 = (long *)0x0;
LAB_0046d6ee:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return plVar19;
LAB_0046f1da:
  bVar31 = *(byte *)(*plVar34 + lVar41);
  bVar2 = *(byte *)(lVar36 + lVar41);
  if (bVar31 == bVar2) {
    if (bVar31 == 0) {
      sVar3 = *(short *)(*(long *)(lVar33 + 8) + uVar37 * 2);
      if (-1 < sVar3) {
        if ((*(byte *)((long)sVar3 * 0x10 + *(long *)(*(long *)(lVar33 + 0x18) + 8) + 8) & 0xf) == 0
           ) goto LAB_0046f108;
        goto LAB_0046f060;
      }
      if (sVar3 != -1) goto LAB_0046f108;
      uVar4 = *(ushort *)(lVar33 + 0x5e);
      if ((int)(uint)uVar4 <= (int)(uVar28 + 1)) goto LAB_0046f215;
      goto LAB_0046f071;
    }
  }
  else if (sqlite3UpperToLower[bVar31] != sqlite3UpperToLower[bVar2]) goto LAB_0046f100;
  lVar41 = lVar41 + 1;
  goto LAB_0046f1da;
LAB_0046f215:
  uVar28 = uVar28 + 1;
LAB_0046f10c:
  if (uVar28 == uVar4) goto LAB_0046f11c;
LAB_0046f030:
  lVar33 = *(long *)(lVar33 + 0x28);
  if (lVar33 == 0) goto LAB_0046f35c;
  goto LAB_0046f03d;
LAB_0046dbf4:
  do {
    lVar33 = 0;
    while (*(int *)(uVar44 + 0x40) != *(int *)((long)puVar49 + lVar33 * 4 + 600)) {
      lVar33 = lVar33 + 1;
      if (lVar33 == iVar32) {
        uVar43 = uVar44 + 0x70;
        if (uVar37 <= uVar43) goto LAB_0046dba7;
        goto LAB_0046db91;
      }
    }
    uVar44 = uVar44 + 0x70;
    uVar29 = uVar29 | 1L << ((byte)lVar33 & 0x3f);
  } while (uVar44 < uVar37);
  goto LAB_0046dba7;
LAB_0046d655:
  iVar14 = 0;
  if (lVar36 == *(long *)(uVar39 + 0x38)) {
LAB_0046d8c7:
    whereLoopClearUnion(lVar45,uVar39);
    *(long *)(uVar39 + 0x38) = lVar36;
    *(undefined2 *)(uVar39 + 0x2c) = 0;
    *(undefined2 *)(uVar39 + 0x30) = 3;
    *(undefined4 *)(uVar39 + 0x28) = 0;
LAB_0046d8fa:
    wherePathSolver_isra_0(plVar19,0);
    if (*(char *)(lVar6 + 99) == '\0') {
      if (plVar19[2] == 0) goto LAB_0046de95;
      wherePathSolver_isra_0(plVar19,(int)(short)(*(short *)((long)plVar19 + 0x46) + 1));
      if (*(char *)(lVar6 + 99) == '\0') goto LAB_0046d950;
    }
  }
  else {
LAB_0046d673:
    sqlite3DbFreeNN(lVar45);
    whereLoopClearUnion(lVar45,uVar39);
    *(long *)(uVar39 + 0x38) = lVar36;
    *(undefined2 *)(uVar39 + 0x30) = 3;
    *(undefined2 *)(uVar39 + 0x2c) = 0;
    *(undefined4 *)(uVar39 + 0x28) = 0;
    if (iVar14 == 0) goto LAB_0046d8fa;
  }
  goto LAB_0046d6bf;
}

