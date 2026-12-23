
/* WARNING: Type propagation algorithm not settling */

ulong sqlite3WhereCodeOneLoopStart
                (long *param_1,long *param_2,long param_3,ulong param_4,int *param_5,ulong param_6)

{
  bool bVar1;
  byte bVar2;
  undefined4 uVar3;
  byte bVar4;
  char cVar5;
  ushort uVar6;
  ushort uVar7;
  short sVar8;
  int iVar9;
  bool bVar10;
  bool bVar11;
  byte bVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  uint *puVar20;
  c_char *s;
  usize uVar21;
  undefined8 uVar22;
  char *pcVar23;
  ushort uVar24;
  int iVar25;
  uint uVar26;
  undefined4 uVar27;
  undefined4 uVar28;
  int iVar29;
  uint uVar30;
  int *piVar31;
  undefined8 *puVar32;
  undefined1 *puVar33;
  long *plVar34;
  byte *pbVar35;
  undefined1 uVar36;
  long lVar37;
  undefined8 *puVar38;
  undefined4 *puVar39;
  char *pcVar40;
  long lVar41;
  long lVar42;
  long lVar43;
  char cVar44;
  undefined1 uVar45;
  ulong uVar46;
  long lVar47;
  long lVar48;
  char *pcVar49;
  uint uVar50;
  long lVar51;
  uint uVar52;
  ulong uVar53;
  byte *pbVar54;
  long lVar55;
  long lVar56;
  long *plVar57;
  int iVar58;
  undefined8 *puVar59;
  ulong uVar60;
  uint uVar61;
  undefined8 uVar62;
  undefined8 uVar63;
  undefined8 uVar64;
  undefined8 uVar65;
  undefined8 uVar66;
  undefined8 uVar67;
  uint local_1ac;
  long *local_198;
  long *local_180;
  undefined8 *local_168;
  byte *local_160;
  int local_14c;
  long local_100;
  int local_f8;
  code *local_f0;
  code *pcStack_e8;
  undefined8 local_e0;
  long lStack_d8;
  undefined1 local_d0;
  undefined2 uStack_cf;
  undefined1 uStack_cd;
  short sStack_cc;
  undefined2 uStack_ca;
  undefined8 uStack_c8;
  long lStack_c0;
  long lStack_b8;
  long local_b0;
  undefined2 local_98;
  
  bVar4 = *(byte *)(param_5 + 0xd);
  uVar60 = param_4 & 0xffffffff;
  lVar51 = *(long *)(param_3 + 8) + (ulong)bVar4 * 0x70;
  iVar29 = *(int *)(lVar51 + 0x48);
  uVar53 = param_6;
  if (0 < (int)*(uint *)(param_3 + 0x254)) {
    uVar46 = 0;
    do {
      if (*(int *)(param_3 + 600 + uVar46 * 4) == iVar29) {
        uVar53 = param_6 & (1L << (uVar46 & 0x3f) ^ 0xffffffffffffffffU);
        break;
      }
      uVar46 = uVar46 + 1;
    } while (*(uint *)(param_3 + 0x254) != uVar46);
  }
  lVar37 = *param_1;
  *(ulong *)(param_5 + 0x16) = uVar53;
  lVar55 = *(long *)(param_5 + 0x14);
  uVar53 = *(ulong *)(param_3 + 0x60);
  iVar14 = *(int *)((long)param_1 + 0x44) + -1;
  iVar9 = *(int *)((long)param_1 + 0x44) + -2;
  param_5[3] = iVar14;
  param_5[4] = iVar14;
  *(int *)((long)param_1 + 0x44) = iVar9;
  param_5[6] = iVar9;
  if ((bVar4 != 0) && ((*(byte *)(lVar51 + 0x44) >> 3 & 1) != 0)) {
    iVar13 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar13;
    *param_5 = iVar13;
    iVar25 = (int)param_2[0x13];
    if (iVar25 < *(int *)((long)param_2 + 0x9c)) {
      puVar38 = (undefined8 *)(param_2[0x12] + (long)iVar25 * 0x18);
      *(int *)(param_2 + 0x13) = iVar25 + 1;
      *puVar38 = 0x46;
      *(int *)(puVar38 + 1) = iVar13;
      *(undefined4 *)((long)puVar38 + 0xc) = 0;
      puVar38[2] = 0;
    }
    else {
      growOp3(param_2,0x46,0,iVar13,0);
    }
  }
  iVar13 = (int)param_4;
  if (0 < iVar13) {
    piVar31 = (int *)(param_3 + (param_4 & 0xffffffff) * 0x60 + 0x358);
    uVar60 = param_4 & 0xffffffff;
    do {
      if (*piVar31 != 0) goto LAB_010c5b98;
      uVar46 = uVar60 - 1;
      bVar1 = 0 < (long)uVar60;
      piVar31 = piVar31 + -0x18;
      uVar60 = uVar46;
    } while (uVar46 != 0 && bVar1);
    uVar60 = 0;
  }
LAB_010c5b98:
  if ((*(ushort *)(lVar51 + 0x45) >> 4 & 1) != 0) {
    iVar13 = (int)param_2[0x13];
    uVar27 = *(undefined4 *)(lVar51 + 0x38);
    uVar28 = *(undefined4 *)(lVar51 + 0x3c);
    if (iVar13 < *(int *)((long)param_2 + 0x9c)) {
      puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar13 * 0x18);
      *(int *)(param_2 + 0x13) = iVar13 + 1;
      *puVar39 = 0xd;
      puVar39[1] = uVar28;
      puVar39[2] = 0;
      puVar39[3] = uVar27;
      *(undefined8 *)(puVar39 + 4) = 0;
    }
    else {
      growOp3(param_2,0xd,uVar28,0);
    }
    iVar13 = (int)param_2[0x13];
    if (iVar13 < *(int *)((long)param_2 + 0x9c)) {
      puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar13 * 0x18);
      *(int *)(param_2 + 0x13) = iVar13 + 1;
      *puVar39 = 0xe;
      puVar39[1] = uVar28;
      puVar39[2] = iVar14;
      puVar39[3] = 0;
      *(undefined8 *)(puVar39 + 4) = 0;
    }
    else {
      iVar13 = growOp3(param_2,0xe,uVar28,iVar14,0);
    }
    lVar37 = 0;
    param_5[0xf] = iVar13;
    *(undefined1 *)((long)param_5 + 0x35) = 0xb;
    goto LAB_010c6f58;
  }
  uVar53 = uVar53 >> (param_4 & 0x3f);
  uVar26 = *(uint *)(lVar55 + 0x28);
  uVar61 = (uint)uVar53;
  uVar16 = uVar61 & 1;
  if ((uVar26 >> 10 & 1) == 0) {
    uVar27 = *(undefined4 *)(param_3 + (long)(int)uVar60 * 0x60 + 0x364);
    if (((uVar26 >> 8 & 1) != 0) && ((uVar26 & 5) != 0)) {
      lVar37 = param_1[7];
      uVar22 = **(undefined8 **)(lVar55 + 0x38);
      iVar14 = (int)lVar37 + 1;
      *(int *)(param_1 + 7) = iVar14;
      iVar13 = codeEqualityTerm(param_1,uVar22,param_5,0,uVar16,iVar14);
      if (((int)lVar37 != -1) && (iVar13 != iVar14)) {
        bVar4 = *(byte *)((long)param_1 + 0x1f);
        if (bVar4 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
          *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar14;
        }
      }
      iVar14 = (int)param_2[0x13];
      iVar25 = param_5[4];
      if (iVar14 < *(int *)((long)param_2 + 0x9c)) {
        puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar14 * 0x18);
        *(int *)(param_2 + 0x13) = iVar14 + 1;
        *puVar39 = 0x20;
        puVar39[1] = iVar29;
        puVar39[2] = iVar25;
        puVar39[3] = iVar13;
        *(undefined8 *)(puVar39 + 4) = 0;
      }
      else {
        growOp3(param_2,0x20,iVar29);
      }
      lVar37 = 0;
      *(undefined1 *)((long)param_5 + 0x35) = 0xb3;
      goto LAB_010c6f58;
    }
    if (((uVar26 ^ 0xffffffff) & 0x102) != 0) {
      if ((uVar26 >> 9 & 1) == 0) {
        if ((uVar26 >> 0xd & 1) == 0) {
          if ((*(ushort *)(lVar51 + 0x45) >> 5 & 1) == 0) {
            *(undefined1 *)((long)param_5 + 0x35) =
                 *(undefined1 *)((long)&sqlite3WhereCodeOneLoopStart_aStep + (uVar53 & 1));
            uVar36 = *(undefined1 *)((long)&sqlite3WhereCodeOneLoopStart_aStart + (uVar53 & 1));
            param_5[0xe] = iVar29;
            iVar14 = sqlite3VdbeAddOp2(param_2,uVar36,iVar29);
            lVar37 = 0;
            *(undefined1 *)((long)param_5 + 0x37) = 1;
            param_5[0xf] = iVar14 + 1;
          }
          else {
            lVar37 = 0;
            *(undefined1 *)((long)param_5 + 0x35) = 0xb3;
          }
        }
        else {
          iVar25 = *(int *)((long)param_1 + 0x34);
          iVar14 = (int)param_1[7] + 1;
          iVar15 = *(int *)((long)param_1 + 0x44) + -1;
          *(int *)((long)param_1 + 0x34) = iVar25 + 1;
          *(int *)(param_1 + 7) = iVar14;
          *(int *)((long)param_1 + 0x44) = iVar15;
          lVar41 = *(long *)(lVar51 + 0x28);
          plVar57 = (long *)**(undefined8 **)(lVar55 + 0x38);
          lVar55 = plVar57[4];
          *(undefined1 *)((long)param_5 + 0x35) = 0x42;
          param_5[0xe] = iVar14;
          if (*(byte *)(param_3 + 0x40) < 2) {
            puVar20 = *(uint **)(param_3 + 8);
          }
          else {
            uVar16 = (uint)*(byte *)(param_3 + 0x40) - iVar13;
            puVar20 = (uint *)sqlite3DbMallocRaw(lVar37,(long)(int)(uVar16 - 1) * 0x70 + 0x78);
            if (puVar20 == (uint *)0x0) {
              return param_6;
            }
            *puVar20 = uVar16 & 0xff;
            puVar20[1] = uVar16 & 0xff;
            uVar22 = *(undefined8 *)(lVar51 + 0x28);
            uVar63 = *(undefined8 *)(lVar51 + 0x20);
            uVar62 = *(undefined8 *)(lVar51 + 0x18);
            uVar65 = *(undefined8 *)(lVar51 + 0x10);
            uVar64 = *(undefined8 *)(lVar51 + 8);
            *(undefined8 *)(puVar20 + 0xc) = *(undefined8 *)(lVar51 + 0x30);
            *(undefined8 *)(puVar20 + 10) = uVar22;
            *(undefined8 *)(puVar20 + 8) = uVar63;
            *(undefined8 *)(puVar20 + 6) = uVar62;
            *(undefined8 *)(puVar20 + 4) = uVar65;
            *(undefined8 *)(puVar20 + 2) = uVar64;
            uVar22 = *(undefined8 *)(lVar51 + 0x68);
            uVar63 = *(undefined8 *)(lVar51 + 0x60);
            uVar62 = *(undefined8 *)(lVar51 + 0x58);
            uVar65 = *(undefined8 *)(lVar51 + 0x40);
            uVar64 = *(undefined8 *)(lVar51 + 0x38);
            uVar67 = *(undefined8 *)(lVar51 + 0x50);
            uVar66 = *(undefined8 *)(lVar51 + 0x48);
            *(undefined8 *)(puVar20 + 0x1c) = *(undefined8 *)(lVar51 + 0x70);
            *(undefined8 *)(puVar20 + 0x1a) = uVar22;
            *(undefined8 *)(puVar20 + 0x18) = uVar63;
            *(undefined8 *)(puVar20 + 0x16) = uVar62;
            *(undefined8 *)(puVar20 + 0x14) = uVar67;
            *(undefined8 *)(puVar20 + 0x12) = uVar66;
            *(undefined8 *)(puVar20 + 0x10) = uVar65;
            *(undefined8 *)(puVar20 + 0xe) = uVar64;
            if (1 < (int)uVar16) {
              lVar42 = *(long *)(param_3 + 8);
              lVar47 = (ulong)uVar16 - 1;
              lVar48 = 0x78;
              pbVar54 = (byte *)(param_5 + 0x25);
              do {
                puVar38 = (undefined8 *)((long)puVar20 + lVar48);
                lVar47 = lVar47 + -1;
                lVar48 = lVar48 + 0x70;
                puVar32 = (undefined8 *)(lVar42 + 8 + (ulong)*pbVar54 * 0x70);
                uVar64 = puVar32[3];
                uVar63 = puVar32[2];
                uVar62 = puVar32[5];
                uVar22 = puVar32[4];
                uVar65 = *puVar32;
                puVar38[1] = puVar32[1];
                *puVar38 = uVar65;
                puVar38[3] = uVar64;
                puVar38[2] = uVar63;
                puVar38[5] = uVar62;
                puVar38[4] = uVar22;
                uVar63 = puVar32[10];
                uVar62 = puVar32[0xd];
                uVar22 = puVar32[0xc];
                uVar65 = puVar32[7];
                uVar64 = puVar32[6];
                uVar67 = puVar32[9];
                uVar66 = puVar32[8];
                puVar38[0xb] = puVar32[0xb];
                puVar38[10] = uVar63;
                puVar38[0xd] = uVar62;
                puVar38[0xc] = uVar22;
                puVar38[7] = uVar65;
                puVar38[6] = uVar64;
                puVar38[9] = uVar67;
                puVar38[8] = uVar66;
                pbVar54 = pbVar54 + 0x60;
              } while (lVar47 != 0);
            }
          }
          if ((*(ushort *)(param_3 + 0x3c) >> 4 & 1) == 0) {
            if (*(char *)(lVar41 + 0x30) < '\0') {
              for (lVar48 = *(long *)(lVar41 + 0x10);
                  (lVar48 != 0 && ((*(ushort *)(lVar48 + 99) & 3) != 2));
                  lVar48 = *(long *)(lVar48 + 0x28)) {
              }
              iVar13 = *(int *)((long)param_1 + 0x34);
              *(int *)((long)param_1 + 0x34) = iVar13 + 1;
              sqlite3VdbeAddOp2(param_2,0x73,iVar13,*(undefined2 *)(lVar48 + 0x5e));
              sqlite3VdbeSetP4KeyInfo(param_1,lVar48);
            }
            else {
              iVar13 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar13;
              sqlite3VdbeAddOp2(param_2,0x49,0);
            }
            local_1ac = (int)param_1[7] + 1;
            *(uint *)(param_1 + 7) = local_1ac;
          }
          else {
            iVar13 = 0;
            local_1ac = 0;
          }
          iVar17 = sqlite3VdbeAddOp2(param_2,0x46,0,iVar14);
          iVar58 = *(int *)(param_3 + 0x7c);
          if (iVar58 < 2) {
            lVar48 = 0;
          }
          else {
            lVar47 = 0;
            lVar48 = 0;
            lVar42 = 0;
            do {
              plVar34 = (long *)(*(long *)(param_3 + 0x88) + lVar47);
              if (((plVar34 != plVar57) && ((*(ushort *)((long)plVar34 + 0x12) & 6) == 0)) &&
                 ((*(ushort *)(*(long *)(param_3 + 0x88) + lVar47 + 0x14) & 0x1fff) != 0)) {
                if (*plVar34 == 0) {
                  uVar22 = 0;
                }
                else {
                  uVar22 = exprDup(lVar37,*plVar34,0,0);
                }
                lVar42 = sqlite3ExprAnd(param_1,lVar42,uVar22);
                iVar58 = *(int *)(param_3 + 0x7c);
              }
              lVar48 = lVar48 + 1;
              lVar47 = lVar47 + 0x38;
            } while (lVar48 < iVar58);
            lVar48 = 0;
            if (lVar42 != 0) {
              lVar48 = sqlite3PExpr(param_1,0x1002c,0,lVar42);
            }
          }
          sqlite3VdbeExplain(param_1,1,"MULTI-INDEX OR");
          if (*(int *)(lVar55 + 0x14) < 1) {
            sqlite3VdbeExplainPop(param_1);
            param_5[0x10] = 0;
            param_5[0x11] = 0;
            bVar1 = true;
          }
          else {
            uVar60 = 0;
            bVar1 = false;
            local_168 = (undefined8 *)0x0;
            do {
              plVar34 = (long *)(*(long *)(lVar55 + 0x20) + uVar60 * 0x38);
              if ((*(int *)((long)plVar34 + 0x1c) == iVar29) ||
                 ((*(ushort *)((long)plVar34 + 0x14) >> 10 & 1) != 0)) {
                if (*plVar34 == 0) {
                  if (*(char *)(lVar37 + 99) == '\0') {
                    lVar47 = 0;
                    goto LAB_010c7e8c;
                  }
                }
                else {
                  lVar47 = exprDup(lVar37,*plVar34,0,0);
                  if (*(char *)(lVar37 + 99) == '\0') {
LAB_010c7e8c:
                    lVar42 = lVar47;
                    if (lVar48 != 0) {
                      *(long *)(lVar48 + 0x10) = lVar47;
                      lVar42 = lVar48;
                    }
                    iVar58 = (int)uVar60;
                    sqlite3VdbeExplain(param_1,1,"INDEX %d",iVar58 + 1);
                    lVar42 = sqlite3WhereBegin(param_1,puVar20,lVar42,0,0,0x20,iVar25);
                    if (lVar42 != 0) {
                      sqlite3WhereExplainOneScan(param_1,puVar20,lVar42 + 0x358,0);
                      iVar18 = 0;
                      if ((*(ushort *)(param_3 + 0x3c) >> 4 & 1) == 0) {
                        plVar34 = (long *)(lVar41 + 0x10);
                        if (uVar60 == *(int *)(lVar55 + 0x14) - 1) {
                          iVar58 = -1;
                        }
                        if (*(char *)(lVar41 + 0x30) < '\0') {
                          do {
                            lVar43 = *plVar34;
                            plVar34 = (long *)(lVar43 + 0x28);
                          } while ((*(ushort *)(lVar43 + 99) & 3) != 2);
                          uVar7 = *(ushort *)(lVar43 + 0x5e);
                          uVar53 = (ulong)uVar7;
                          iVar19 = sqlite3GetTempRange(param_1,uVar53);
                          if (uVar7 != 0) {
                            lVar56 = 0;
                            iVar18 = iVar19;
                            do {
                              sqlite3ExprCodeGetColumnOfTable
                                        (param_2,lVar41,iVar29,
                                         (long)*(short *)(*(long *)(lVar43 + 8) + lVar56),iVar18);
                              lVar56 = lVar56 + 2;
                              iVar18 = iVar18 + 1;
                            } while (uVar53 * 2 != lVar56);
                          }
                          if (iVar58 == 0) {
                            iVar18 = 0;
LAB_010c81ac:
                            sqlite3VdbeAddOp3(param_2,0x5f,iVar19,uVar53,local_1ac);
                            sqlite3VdbeAddOp4Int(param_2,0x88,iVar13,local_1ac,iVar19,uVar53);
                            if ((iVar58 != 0) && (0 < (int)*(uint *)(param_2 + 0x13))) {
                              *(undefined2 *)
                               (param_2[0x12] + (ulong)*(uint *)(param_2 + 0x13) * 0x18 + -0x16) =
                                   0x10;
                            }
                          }
                          else {
                            iVar18 = sqlite3VdbeAddOp4Int(param_2,0x1f,iVar13,0,iVar19,uVar53);
                            if (-1 < iVar58) goto LAB_010c81ac;
                          }
                          uVar16 = (uint)uVar7;
                          if (uVar16 == 1) {
                            if ((iVar19 != 0) &&
                               (bVar4 = *(byte *)((long)param_1 + 0x1f), bVar4 < 8)) {
                              *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
                              *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar19;
                            }
                          }
                          else if ((int)param_1[5] < (int)uVar16) {
                            *(uint *)(param_1 + 5) = uVar16;
                            *(int *)((long)param_1 + 0x2c) = iVar19;
                          }
                        }
                        else {
                          sqlite3ExprCodeGetColumnOfTable
                                    (param_2,lVar41,iVar29,0xffffffff,local_1ac);
                          iVar18 = sqlite3VdbeAddOp4Int(param_2,0x2e,iVar13,0,local_1ac,iVar58);
                        }
                      }
                      iVar58 = (int)param_2[0x13];
                      if (iVar58 < *(int *)((long)param_2 + 0x9c)) {
                        puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar58 * 0x18);
                        *(int *)(param_2 + 0x13) = iVar58 + 1;
                        *puVar39 = 0xc;
                        puVar39[1] = iVar14;
                        *(undefined8 *)(puVar39 + 4) = 0;
                        puVar39[2] = iVar15;
                        puVar39[3] = 0;
                      }
                      else {
                        growOp3(param_2,0xc,iVar14,iVar15,0);
                      }
                      if (iVar18 != 0) {
                        puVar33 = &sqlite3VdbeGetOp_dummy;
                        if (*(char *)(*param_2 + 99) == '\0') {
                          iVar58 = (int)param_2[0x13] + -1;
                          if (-1 < iVar18) {
                            iVar58 = iVar18;
                          }
                          puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar58 * 0x18);
                        }
                        *(int *)(puVar33 + 8) = (int)param_2[0x13];
                      }
                      lVar43 = *(long *)(lVar42 + 0x3a8);
                      if ((*(byte *)(lVar42 + 0x44) & 2) != 0) {
                        bVar1 = true;
                      }
                      if ((*(byte *)(lVar43 + 0x29) >> 1 & 1) == 0) {
                        local_168 = (undefined8 *)0;
                      }
                      else if ((uVar60 == 0) ||
                              ((undefined8 *)*(long *)(lVar43 + 0x20) == local_168)) {
                        lVar43 = *(long *)(lVar43 + 0x20);
                        local_168 = (undefined8 *)lVar43;
                        if ((*(char *)(lVar41 + 0x30) < '\0') &&
                           (local_168 = (undefined8 *)0, (*(ushort *)(lVar43 + 99) & 3) != 2)) {
                          local_168 = (undefined8 *)lVar43;
                        }
                      }
                      else {
                        local_168 = (undefined8 *)0;
                      }
                      if ((*(byte *)(lVar42 + 0x44) & 1) != 0) {
                        *(byte *)(param_3 + 0x44) = *(byte *)(param_3 + 0x44) | 1;
                      }
                      sqlite3WhereEnd();
                      iVar58 = (int)param_1[0x23];
                      if (iVar58 == 0) {
                        uVar27 = 0;
                      }
                      else {
                        plVar34 = (long *)param_1[2];
                        if (iVar58 < 0) {
                          iVar58 = (int)plVar34[0x13] + -1;
                        }
                        puVar33 = &sqlite3VdbeGetOp_dummy;
                        if (*(char *)(*plVar34 + 99) == '\0') {
                          puVar33 = (undefined1 *)(plVar34[0x12] + (long)iVar58 * 0x18);
                        }
                        uVar27 = *(undefined4 *)(puVar33 + 8);
                      }
                      *(undefined4 *)(param_1 + 0x23) = uVar27;
                    }
                  }
                  if (lVar47 != 0) {
                    sqlite3ExprDeleteNN(lVar37);
                  }
                }
              }
              uVar60 = uVar60 + 1;
            } while ((long)uVar60 < (long)*(int *)(lVar55 + 0x14));
            bVar1 = !bVar1;
            sqlite3VdbeExplainPop(param_1);
            *(undefined8 **)(param_5 + 0x10) = local_168;
            if (local_168 != (undefined8 *)0x0) {
              param_5[2] = iVar25;
            }
          }
          if (lVar48 != 0) {
            *(undefined8 *)(lVar48 + 0x10) = 0;
            sqlite3ExprDeleteNN(lVar37,lVar48);
          }
          if (*(char *)(*param_2 + 99) == '\0') {
            iVar14 = (int)param_2[0x13] + -1;
            if (-1 < iVar17) {
              iVar14 = iVar17;
            }
            puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar14 * 0x18);
          }
          else {
            puVar33 = &sqlite3VdbeGetOp_dummy;
          }
          *(int *)(puVar33 + 4) = (int)param_2[0x13];
          sqlite3VdbeGoto(param_2,param_5[3]);
          sqlite3VdbeResolveLabel(param_2,iVar15);
          if (1 < *(byte *)(param_3 + 0x40)) {
            sqlite3DbFree(lVar37,puVar20);
          }
          if (bVar1) {
            disableTerm(param_5,plVar57);
          }
          lVar37 = 0;
        }
        goto LAB_010c6f58;
      }
      uVar7 = *(ushort *)(lVar55 + 0x18);
      uVar60 = (ulong)uVar7;
      lVar41 = *(long *)(lVar55 + 0x20);
      uVar50 = (uint)*(ushort *)(lVar55 + 0x1a);
      if ((uVar26 >> 5 & 1) == 0) {
        local_198 = (long *)0x0;
        uVar46 = uVar60;
        uVar30 = 0;
      }
      else {
        local_198 = *(long **)(*(long *)(lVar55 + 0x38) + uVar60 * 8);
        uVar46 = (ulong)(uVar7 + 1);
        uVar30 = uVar50;
      }
      iVar14 = param_5[2];
      uVar52 = (uint)*(ushort *)(lVar55 + 0x1c);
      if ((uVar26 >> 4 & 1) == 0) {
        bVar1 = false;
        plVar57 = (long *)0x0;
      }
      else {
        if (uVar30 <= *(ushort *)(lVar55 + 0x1c)) {
          uVar30 = uVar52;
        }
        plVar57 = *(long **)(*(long *)(lVar55 + 0x38) + uVar46 * 8);
        if ((*(ushort *)((long)plVar57 + 0x12) >> 8 & 1) != 0) {
          iVar25 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar25;
          param_5[0xb] = iVar25;
          sqlite3VdbeAddOp2(param_2,0x46,1);
          iVar25 = param_5[0xb];
          lVar48 = param_2[0x13];
          param_5[0xb] = iVar25 << 1;
          param_5[0xc] = (int)lVar48;
          param_5[0xb] = uVar61 & 1 ^ (uint)(*(char *)(*(long *)(lVar41 + 0x38) + uVar60) == '\x01')
                         | iVar25 << 1;
        }
        if (local_198 == (long *)0x0) {
          sVar8 = *(short *)(*(long *)(lVar41 + 8) + uVar60 * 2);
          if ((long)sVar8 < 0) {
            if (sVar8 == -2) goto LAB_010c74ec;
          }
          else if ((*(byte *)(*(long *)(*(long *)(lVar41 + 0x18) + 8) + (long)sVar8 * 0x10 + 8) &
                   0xf) == 0) {
LAB_010c74ec:
            bVar1 = true;
            goto LAB_010c64dc;
          }
        }
        bVar1 = false;
      }
LAB_010c64dc:
      if ((*(uint *)(lVar55 + 0x28) & 0x80030) == 0x80000) {
        iVar25 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar25;
        param_5[9] = iVar25;
        if (*param_5 != 0) {
          sqlite3VdbeAddOp2(param_2,0x46,0,iVar25);
        }
        bVar1 = true;
        uVar30 = 1;
        iVar15 = *(int *)((long)param_1 + 0x44) + -1;
        *(int *)((long)param_1 + 0x44) = iVar15;
        param_5[10] = iVar15;
      }
      else {
        iVar25 = 0;
      }
      if ((uVar7 < *(ushort *)(lVar41 + 0x60)) &&
         ((uint)(*(char *)(*(long *)(lVar41 + 0x38) + uVar60) != '\0') != (uVar61 & 1))) {
        bVar10 = !bVar1;
        uVar26 = uVar50 & 0xff;
        local_180 = local_198;
        bVar1 = false;
        local_198 = plVar57;
        uVar50 = uVar52;
        uVar52 = uVar26;
      }
      else {
        bVar10 = true;
        local_180 = plVar57;
      }
      if ((0 < iVar13) && ((*(byte *)(lVar55 + 0x2a) >> 4 & 1) != 0)) {
        sqlite3VdbeAddOp1(param_2,0x86,iVar14);
      }
      lVar48 = *(long *)(param_5 + 0x14);
      iVar15 = (int)param_1[7];
      lVar47 = *param_1;
      plVar57 = (long *)param_1[2];
      uVar6 = *(ushort *)(lVar48 + 0x18);
      uVar22 = *(undefined8 *)(lVar48 + 0x20);
      uVar24 = *(ushort *)(lVar48 + 0x2e);
      uVar46 = (ulong)uVar24;
      iVar13 = uVar30 + uVar6;
      local_14c = iVar15 + 1;
      *(int *)(param_1 + 7) = iVar15 + iVar13;
      s = (c_char *)sqlite3IndexAffinityStr(lVar47,uVar22);
      if (s == (c_char *)0x0) {
LAB_010c66f8:
        local_160 = (byte *)0x0;
      }
      else {
        uVar21 = strlen(s);
        if (lVar47 == 0) {
          local_160 = (byte *)sqlite3Malloc(uVar21 + 1);
        }
        else {
          local_160 = (byte *)sqlite3DbMallocRawNN(lVar47,uVar21 + 1);
        }
        if (local_160 == (____u8)0x0) goto LAB_010c66f8;
        memcpyFast(local_160,s,uVar21 + 1);
      }
      if (uVar24 != 0) {
        iVar58 = param_5[2];
        sqlite3VdbeAddOp3(plVar57,0x49,0,iVar15 + 1,iVar15 + (uint)uVar24);
        bVar11 = (uVar53 & 1) != 0;
        uVar27 = 0x26;
        if (bVar11) {
          uVar27 = 0x22;
        }
        uVar28 = 0x1a;
        if (bVar11) {
          uVar28 = 0x17;
        }
        sqlite3VdbeAddOp1(plVar57,uVar27,iVar58);
        iVar15 = sqlite3VdbeAddOp0(plVar57,0xb);
        iVar17 = sqlite3VdbeAddOp4Int(plVar57,uVar28,iVar58,0,local_14c,uVar46);
        param_5[5] = iVar17;
        if (*(char *)(*plVar57 + 99) == '\0') {
          iVar17 = (int)plVar57[0x13] + -1;
          if (-1 < iVar15) {
            iVar17 = iVar15;
          }
          puVar33 = (undefined1 *)(plVar57[0x12] + (long)iVar17 * 0x18);
        }
        else {
          puVar33 = &sqlite3VdbeGetOp_dummy;
        }
        uVar26 = 0;
        *(int *)(puVar33 + 8) = (int)plVar57[0x13];
        iVar15 = local_14c;
        do {
          iVar17 = (int)plVar57[0x13];
          if (iVar17 < *(int *)((long)plVar57 + 0x9c)) {
            puVar39 = (undefined4 *)(plVar57[0x12] + (long)iVar17 * 0x18);
            *(int *)(plVar57 + 0x13) = iVar17 + 1;
            *puVar39 = 0x5c;
            puVar39[1] = iVar58;
            puVar39[2] = uVar26;
            puVar39[3] = iVar15;
            *(undefined8 *)(puVar39 + 4) = 0;
          }
          else {
            growOp3(plVar57,0x5c,iVar58,uVar26,iVar15);
          }
          uVar26 = uVar26 + 1;
          iVar15 = iVar15 + 1;
        } while (uVar24 != uVar26);
      }
      if ((uint)uVar24 < (uint)uVar6) {
        do {
          plVar34 = *(long **)(*(long *)(lVar48 + 0x38) + uVar46 * 8);
          iVar58 = (int)uVar46;
          iVar15 = codeEqualityTerm(param_1,plVar34,param_5,uVar46 & 0xffffffff,uVar16,
                                    local_14c + iVar58);
          if (iVar15 == local_14c + iVar58) {
LAB_010c6930:
            uVar24 = *(ushort *)((long)plVar34 + 0x14);
joined_r0x010c6934:
            if ((uVar24 & 1) != 0) goto LAB_010c6988;
LAB_010c6938:
            if ((uVar24 >> 8 & 1) == 0) {
              pbVar54 = *(byte **)(*plVar34 + 0x18);
              if ((*(ushort *)((long)plVar34 + 0x12) >> 0xb & 1) == 0) {
                pbVar35 = pbVar54;
                while( true ) {
                  bVar4 = *pbVar35;
                  if (1 < bVar4 - 0xac) break;
                  pbVar35 = *(byte **)(pbVar35 + 0x10);
                }
                if (bVar4 == 0xaf) {
                  bVar4 = pbVar35[2];
                }
                uVar26 = (uint)bVar4;
                if (((2 < uVar26 - 0x98) && (uVar26 != 0x74)) &&
                   (((uVar26 != 0xa6 ||
                     (((pbVar35[6] >> 4 & 1) != 0 || (*(long *)(pbVar35 + 0x40) == 0)))) ||
                    ((-1 < (long)*(short *)(pbVar35 + 0x30) &&
                     ((lVar47 = *(long *)(*(long *)(pbVar35 + 0x40) + 8), lVar47 != 0 &&
                      ((*(byte *)(lVar47 + (long)*(short *)(pbVar35 + 0x30) * 0x10 + 8) & 0xf) == 0)
                      ))))))) {
                  iVar15 = (int)plVar57[0x13];
                  iVar17 = param_5[3];
                  if (iVar15 < *(int *)((long)plVar57 + 0x9c)) {
                    puVar39 = (undefined4 *)(plVar57[0x12] + (long)iVar15 * 0x18);
                    *(int *)(plVar57 + 0x13) = iVar15 + 1;
                    *puVar39 = 0x32;
                    puVar39[1] = local_14c + iVar58;
                    puVar39[2] = iVar17;
                    puVar39[3] = 0;
                    *(undefined8 *)(puVar39 + 4) = 0;
                  }
                  else {
                    growOp3(plVar57,0x32,local_14c + iVar58,iVar17,0);
                  }
                }
              }
              if ((*(char *)(*param_1 + 99) != '\0') || ((int)param_1[6] != 0)) goto LAB_010c6864;
              bVar4 = local_160[uVar46];
              bVar12 = sqlite3ExprAffinity(pbVar54);
              if ((bVar4 < 0x41) || (bVar12 < 0x41)) {
                bVar2 = bVar4;
                if (0x40 < bVar12) {
                  bVar2 = bVar12;
                }
                if ((bVar2 & 0xbf) != 1) goto LAB_010c6a94;
              }
              else if (0x42 < bVar12 || 0x42 < bVar4) {
LAB_010c6a94:
                if (bVar4 != 0x41) {
                  uVar24 = 0;
                  while( true ) {
                    bVar12 = *pbVar54;
                    if (1 < bVar12 - 0xac) break;
                    pbVar54 = *(byte **)(pbVar54 + 0x10);
                    if (bVar12 == 0xac) {
                      uVar24 = 1;
                    }
                  }
                  if (bVar12 == 0xaf) {
                    bVar12 = pbVar54[2];
                  }
                  if (bVar12 < 0x99) {
                    if (bVar12 == 0x74) {
                      uVar24 = (ushort)(bVar4 == 0x42 && uVar24 == 0);
                    }
                    else {
                      if (bVar12 != 0x98) goto LAB_010c6864;
LAB_010c6b00:
                      uVar24 = (ushort)(0x42 < bVar4);
                    }
                  }
                  else {
                    if (bVar12 != 0x99) {
                      if (bVar12 == 0xa6) {
                        if (0x42 < bVar4) {
                          uVar24 = *(ushort *)(pbVar54 + 0x30) >> 0xf;
                          goto LAB_010c6b34;
                        }
                      }
                      else if (bVar12 == 0x9a) goto LAB_010c6b00;
                      goto LAB_010c6864;
                    }
                    uVar24 = uVar24 ^ 1;
                  }
LAB_010c6b34:
                  if (uVar24 == 0) goto LAB_010c6864;
                }
              }
              goto LAB_010c699c;
            }
          }
          else {
            if (iVar13 == 1) {
              if ((local_14c == 0) || (bVar4 = *(byte *)((long)param_1 + 0x1f), 7 < bVar4)) {
                local_14c = iVar15;
                goto LAB_010c6930;
              }
              *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
              *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = local_14c;
              uVar24 = *(ushort *)((long)plVar34 + 0x14);
              local_14c = iVar15;
              goto joined_r0x010c6934;
            }
            iVar17 = (int)plVar57[0x13];
            if (*(int *)((long)plVar57 + 0x9c) <= iVar17) {
              growOp3(plVar57,0x4e,iVar15,local_14c + iVar58,0);
              uVar24 = *(ushort *)((long)plVar34 + 0x14);
              goto joined_r0x010c6934;
            }
            puVar39 = (undefined4 *)(plVar57[0x12] + (long)iVar17 * 0x18);
            *(int *)(plVar57 + 0x13) = iVar17 + 1;
            *puVar39 = 0x4e;
            puVar39[1] = iVar15;
            puVar39[2] = local_14c + iVar58;
            puVar39[3] = 0;
            *(undefined8 *)(puVar39 + 4) = 0;
            uVar24 = *(ushort *)((long)plVar34 + 0x14);
            if ((uVar24 & 1) == 0) goto LAB_010c6938;
LAB_010c6988:
            if ((local_160 != (byte *)0x0) && ((*(uint *)(*plVar34 + 4) >> 0xb & 1) != 0)) {
LAB_010c699c:
              local_160[uVar46] = 0x41;
            }
          }
LAB_010c6864:
          uVar46 = uVar46 + 1;
        } while (uVar46 != uVar6);
      }
      local_168 = (undefined8 *)0x0;
      if ((local_160 != (byte *)0x0) && (uVar52 != 0)) {
        local_168 = (undefined8 *)sqlite3DbStrDup(lVar37,local_160 + uVar60);
      }
      lVar48 = 0x10;
      if (iVar25 != 0) {
        lVar48 = 0x28;
      }
      if (local_198 == (long *)0x0) {
        uVar26 = 1;
      }
      else {
        uVar26 = (uint)((*(ushort *)((long)local_198 + 0x14) & 0x28) != 0);
      }
      uVar27 = *(undefined4 *)((long)param_5 + lVar48);
      if (local_180 == (long *)0x0) {
        local_1ac = 1;
      }
      else {
        local_1ac = (uint)((*(ushort *)((long)local_180 + 0x14) & 0x28) != 0);
      }
      uVar61 = (uint)uVar7;
      bVar11 = uVar61 != 0;
      if (local_198 == (long *)0x0) {
        if (bVar1) {
          sqlite3VdbeAddOp2(param_2,0x49,0,local_14c + uVar61);
          uVar26 = 0;
          uVar50 = 1;
LAB_010c73e0:
          uVar61 = uVar61 + 1;
          bVar11 = true;
        }
        else {
          if (iVar25 != 0) {
            sqlite3VdbeAddOp2(param_2,0x49,0,local_14c + uVar61);
            uVar50 = 0;
            goto LAB_010c73e0;
          }
          uVar50 = 0;
        }
      }
      else {
        pcVar23 = *(char **)(*local_198 + 0x18);
        codeExprOrVector(param_1,pcVar23,local_14c + uVar61,uVar50);
        uVar6 = *(ushort *)((long)local_198 + 0x12);
        if ((uVar6 >> 8 & 1) != 0) {
          if (*(char *)(*param_2 + 99) == '\0') {
            puVar33 = (undefined1 *)(param_2[0x12] + (long)(int)param_2[0x13] * 0x18 + -0x18);
          }
          else {
            puVar33 = &sqlite3VdbeGetOp_dummy;
          }
          uVar30 = param_5[0xb];
          *(ushort *)(puVar33 + 2) = (ushort)uVar30 & 1;
          *(uint *)(puVar33 + 0xc) = uVar30 >> 1;
        }
        if (((uVar6 >> 7 & 1) == 0) && (iVar13 = sqlite3ExprCanBeNull(pcVar23), iVar13 != 0)) {
          sqlite3VdbeAddOp2(param_2,0x32,local_14c + uVar61,uVar27);
        }
        if (local_160 != (byte *)0x0) {
          updateRangeAffinityStr(pcVar23,uVar50,local_160 + uVar60);
        }
        cVar44 = *pcVar23;
        uVar61 = uVar50 + uVar61;
        if (cVar44 == -0x51) {
          cVar44 = pcVar23[2];
        }
        if (cVar44 == -0x50) {
LAB_010c7474:
          if (1 < **(int **)(pcVar23 + 0x20)) {
            uVar50 = 0;
            bVar11 = true;
            uVar26 = 1;
            goto LAB_010c74fc;
          }
        }
        else if (cVar44 == -0x77) {
          pcVar23 = *(char **)(pcVar23 + 0x20);
          goto LAB_010c7474;
        }
        disableTerm(param_5,local_198);
        uVar50 = 0;
        bVar11 = true;
      }
LAB_010c74fc:
      if (local_160 != (byte *)0x0) {
        uVar30 = uVar61 - uVar50;
        if (0 < (int)uVar30) {
          iVar13 = uVar30 + 1;
          uVar46 = (ulong)(uVar61 - uVar50);
          pbVar54 = local_160;
          iVar15 = local_14c;
          do {
            if (0x41 < *pbVar54) {
              if ((uint)uVar46 < 2) goto LAB_010c7570;
              pbVar35 = local_160 + uVar30;
              goto LAB_010c7558;
            }
            iVar13 = iVar13 + -1;
            iVar15 = iVar15 + 1;
            pbVar54 = pbVar54 + 1;
            uVar46 = uVar46 - 1;
          } while (1 < iVar13);
        }
      }
      goto LAB_010c7584;
    }
    if ((uVar26 >> 5 & 1) == 0) {
      puVar38 = (undefined8 *)0x0;
      lVar37 = 0;
      if ((uVar26 >> 4 & 1) == 0) goto LAB_010c61f8;
LAB_010c5d74:
      puVar32 = *(undefined8 **)(*(long *)(lVar55 + 0x38) + lVar37 * 8);
    }
    else {
      lVar37 = 1;
      puVar38 = (undefined8 *)**(long **)(lVar55 + 0x38);
      if ((uVar26 >> 4 & 1) != 0) goto LAB_010c5d74;
LAB_010c61f8:
      puVar32 = (undefined8 *)0x0;
    }
    puVar59 = puVar32;
    if ((uVar53 & 1) != 0) {
      puVar59 = puVar38;
      puVar38 = puVar32;
    }
    if (puVar38 == (undefined8 *)0x0) {
      iVar13 = (int)param_2[0x13];
      uVar36 = 0x26;
      if ((uVar53 & 1) != 0) {
        uVar36 = 0x22;
      }
      if (iVar13 < *(int *)((long)param_2 + 0x9c)) {
        puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar13 * 0x18);
        *(int *)(param_2 + 0x13) = iVar13 + 1;
        *puVar33 = uVar36;
        *(undefined2 *)(puVar33 + 2) = 0;
        *(int *)(puVar33 + 4) = iVar29;
        *(undefined4 *)(puVar33 + 8) = uVar27;
        *(undefined4 *)(puVar33 + 0xc) = 0;
        *(undefined8 *)(puVar33 + 0x10) = 0;
        puVar33[1] = 0;
      }
      else {
        growOp3(param_2,uVar36,iVar29,uVar27,0);
      }
    }
    else {
      pbVar54 = (byte *)*puVar38;
      pcVar23 = *(char **)(pbVar54 + 0x18);
      cVar44 = *pcVar23;
      if (cVar44 == -0x51) {
        cVar44 = pcVar23[2];
      }
      pcVar40 = pcVar23;
      if (cVar44 == -0x50) {
LAB_010c6240:
        if (**(int **)(pcVar40 + 0x20) < 2) goto LAB_010c6250;
        if (*(char *)((long)param_1 + 0x1f) == '\0') {
          iVar13 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar13;
        }
        else {
          bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
          *(byte *)((long)param_1 + 0x1f) = bVar4;
          iVar13 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
        }
        local_f0 = (code *)CONCAT44(local_f0._4_4_,iVar13);
        lVar37 = 1;
        codeExprOrVector(param_1,pcVar23,iVar13,1);
        uVar26 = *pbVar54 + 1 & 2;
      }
      else {
        if (cVar44 == -0x77) {
          pcVar40 = *(char **)(pcVar23 + 0x20);
          goto LAB_010c6240;
        }
LAB_010c6250:
        iVar13 = sqlite3ExprCodeTemp(param_1,pcVar23,&local_f0);
        disableTerm(param_5,puVar38);
        uVar26 = (uint)*pbVar54;
        lVar37 = -0x36;
      }
      iVar25 = (int)param_2[0x13];
      uVar36 = (&UNK_0100c0b4)[lVar37 + (ulong)uVar26];
      if (iVar25 < *(int *)((long)param_2 + 0x9c)) {
        puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar25 * 0x18);
        *(int *)(param_2 + 0x13) = iVar25 + 1;
        *puVar33 = uVar36;
        *(undefined2 *)(puVar33 + 2) = 0;
        *(int *)(puVar33 + 4) = iVar29;
        *(int *)(puVar33 + 8) = iVar14;
        *(int *)(puVar33 + 0xc) = iVar13;
        *(undefined8 *)(puVar33 + 0x10) = 0;
        puVar33[1] = 0;
      }
      else {
        growOp3(param_2,uVar36,iVar29,iVar14,iVar13);
      }
      if ((int)local_f0 != 0) {
        bVar4 = *(byte *)((long)param_1 + 0x1f);
        if (bVar4 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
          *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = (int)local_f0;
        }
      }
    }
    if (puVar59 == (undefined8 *)0x0) {
      lVar37 = 0;
      lVar55 = param_2[0x13];
      *(byte *)((long)param_5 + 0x35) = (byte)uVar16 ^ 5;
      param_5[0xe] = iVar29;
      param_5[0xf] = (int)lVar55;
      goto LAB_010c6f58;
    }
    pcVar40 = (char *)*puVar59;
    iVar13 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar13;
    codeExprOrVector(param_1,*(undefined8 *)(pcVar40 + 0x18),iVar13,1);
    pcVar23 = *(char **)(pcVar40 + 0x18);
    cVar5 = *pcVar23;
    cVar44 = cVar5;
    if (cVar5 == -0x51) {
      cVar44 = pcVar23[2];
    }
    pcVar49 = pcVar23;
    if (cVar44 == -0x50) {
LAB_010c6db0:
      if (**(int **)(pcVar49 + 0x20) < 2) goto LAB_010c6dc0;
LAB_010c6e10:
      uVar36 = 0x36;
      uVar45 = 0x38;
    }
    else {
      if (cVar44 == -0x77) {
        pcVar49 = *(char **)(pcVar23 + 0x20);
        goto LAB_010c6db0;
      }
LAB_010c6dc0:
      if ((*pcVar40 != '8') && (*pcVar40 != '6')) goto LAB_010c6e10;
      uVar36 = 0x39;
      uVar45 = 0x37;
    }
    if ((uVar53 & 1) != 0) {
      uVar36 = uVar45;
    }
    if (cVar5 == -0x51) {
      cVar5 = pcVar23[2];
    }
    if (cVar5 == -0x50) {
LAB_010c6e44:
      if (**(int **)(pcVar23 + 0x20) < 2) goto LAB_010c6e54;
    }
    else {
      if (cVar5 == -0x77) {
        pcVar23 = *(char **)(pcVar23 + 0x20);
        goto LAB_010c6e44;
      }
LAB_010c6e54:
      disableTerm(param_5,puVar59);
    }
    iVar15 = (int)param_2[0x13];
    *(byte *)((long)param_5 + 0x35) = (byte)uVar16 ^ 5;
    param_5[0xe] = iVar29;
    param_5[0xf] = iVar15;
    iVar25 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar25;
    if (iVar15 < *(int *)((long)param_2 + 0x9c)) {
      puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar15 * 0x18);
      *(int *)(param_2 + 0x13) = iVar15 + 1;
      *puVar39 = 0x85;
      puVar39[1] = iVar29;
      puVar39[2] = iVar25;
      puVar39[3] = 0;
      *(undefined8 *)(puVar39 + 4) = 0;
    }
    else {
      growOp3(param_2,0x85,iVar29,iVar25,0);
    }
    iVar15 = (int)param_2[0x13];
    if (iVar15 < *(int *)((long)param_2 + 0x9c)) {
      puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar15 * 0x18);
      *(int *)(param_2 + 0x13) = iVar15 + 1;
      *puVar33 = uVar36;
      *(undefined2 *)(puVar33 + 2) = 0;
      *(int *)(puVar33 + 4) = iVar13;
      *(int *)(puVar33 + 8) = iVar14;
      *(int *)(puVar33 + 0xc) = iVar25;
      *(undefined8 *)(puVar33 + 0x10) = 0;
      puVar33[1] = 0;
    }
    else {
      growOp3(param_2,uVar36,iVar13,iVar14,iVar25);
    }
    if (0 < (int)*(uint *)(param_2 + 0x13)) {
      lVar37 = 0;
      *(undefined2 *)(param_2[0x12] + (ulong)*(uint *)(param_2 + 0x13) * 0x18 + -0x16) = 0x53;
      goto LAB_010c6f58;
    }
  }
  else {
    uVar7 = *(ushort *)(lVar55 + 0x2c);
    iVar14 = uVar7 + 2;
    if ((int)param_1[5] < iVar14) {
      iVar13 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = (int)param_1[7] + iVar14;
    }
    else {
      iVar13 = *(int *)((long)param_1 + 0x2c);
      *(int *)(param_1 + 5) = (int)param_1[5] - iVar14;
      *(int *)((long)param_1 + 0x2c) = iVar13 + iVar14;
    }
    iVar14 = param_5[3];
    if (uVar7 != 0) {
      uVar60 = 0;
      do {
        plVar57 = *(long **)(*(long *)(lVar55 + 0x38) + uVar60 * 8);
        if (plVar57 != (long *)0x0) {
          if ((*(ushort *)((long)plVar57 + 0x14) & 1) == 0) {
            codeExprOrVector(param_1,*(undefined8 *)(*plVar57 + 0x18),(iVar13 + 2) + uVar60,1);
          }
          else {
            codeEqualityTerm(param_1,plVar57,param_5,uVar60 & 0xffffffff,uVar16,
                             (iVar13 + 2) + uVar60);
            iVar14 = param_5[4];
          }
        }
        uVar60 = uVar60 + 1;
      } while (uVar7 != uVar60);
    }
    iVar25 = (int)param_2[0x13];
    uVar27 = *(undefined4 *)(lVar55 + 0x18);
    if (iVar25 < *(int *)((long)param_2 + 0x9c)) {
      puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar25 * 0x18);
      *(int *)(param_2 + 0x13) = iVar25 + 1;
      *puVar39 = 0x46;
      puVar39[1] = uVar27;
      puVar39[2] = iVar13;
      puVar39[3] = 0;
      *(undefined8 *)(puVar39 + 4) = 0;
    }
    else {
      growOp3(param_2,0x46,uVar27,iVar13,0);
    }
    iVar25 = (int)param_2[0x13];
    uVar16 = (uint)uVar7;
    if (iVar25 < *(int *)((long)param_2 + 0x9c)) {
      puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar25 * 0x18);
      *(int *)(param_2 + 0x13) = iVar25 + 1;
      *puVar39 = 0x46;
      puVar39[1] = uVar16;
      puVar39[2] = iVar13 + 1;
      puVar39[3] = 0;
      *(undefined8 *)(puVar39 + 4) = 0;
    }
    else {
      growOp3(param_2,0x46,uVar16,iVar13 + 1,0);
    }
    uVar27 = 0xfffffff9;
    if (*(char *)(lVar55 + 0x1c) == '\0') {
      uVar27 = 0xffffffff;
    }
    sqlite3VdbeAddOp4(param_2,9,iVar29,iVar14,iVar13,*(undefined8 *)(lVar55 + 0x20),uVar27);
    *(undefined1 *)(lVar55 + 0x1c) = 0;
    if (*(char *)(lVar37 + 99) != '\0') {
      *(undefined8 *)(lVar55 + 0x20) = 0;
    }
    param_5[0xe] = iVar29;
    uVar36 = 0x3e;
    if (*(char *)(param_3 + 0x42) != '\0') {
      uVar36 = 0xb3;
    }
    *(undefined1 *)((long)param_5 + 0x35) = uVar36;
    param_5[0xf] = (int)param_2[0x13];
    if ((*(byte *)(lVar55 + 0x29) >> 3 & 1) == 0) {
      iVar14 = 0;
    }
    else {
      iVar14 = param_5[0x10];
    }
    if (uVar16 != 0) {
      uVar60 = (ulong)uVar7;
      do {
        plVar57 = *(long **)(*(long *)(lVar55 + 0x38) + uVar60 * 8 + -8);
        iVar25 = iVar14 + -1;
        if ((*(ushort *)((long)plVar57 + 0x14) & 1) != 0) {
          iVar14 = iVar25;
        }
        if ((uVar60 < 0x11) &&
           ((*(ushort *)(lVar55 + 0x1e) >> (ulong)((int)uVar60 - 1U & 0x1f) & 1) != 0)) {
          disableTerm(param_5,plVar57);
        }
        else if ((*(ushort *)((long)plVar57 + 0x14) & 1) != 0) {
          pcVar23 = *(char **)(*plVar57 + 0x10);
          cVar44 = *pcVar23;
          if (cVar44 == -0x51) {
            cVar44 = pcVar23[2];
          }
          if (cVar44 == -0x50) {
LAB_010c5fcc:
            if (**(int **)(pcVar23 + 0x20) != 1) goto LAB_010c5f68;
          }
          else if (cVar44 == -0x77) {
            pcVar23 = *(char **)(pcVar23 + 0x20);
            goto LAB_010c5fcc;
          }
          if (*(char *)(lVar37 + 99) == '\0') {
            iVar25 = *(int *)(*(long *)(param_5 + 0x12) + (long)iVar25 * 0x14 + 4);
            if (iVar25 < 0) {
              iVar25 = (int)param_2[0x13] + -1;
            }
            puVar33 = &sqlite3VdbeGetOp_dummy;
            if (*(char *)(*param_2 + 99) == '\0') {
              puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar25 * 0x18);
            }
            iVar25 = (int)param_2[0x13];
            uVar27 = *(undefined4 *)(puVar33 + 4);
            uVar28 = *(undefined4 *)(puVar33 + 8);
            uVar36 = *puVar33;
            uVar3 = *(undefined4 *)(puVar33 + 0xc);
            if (iVar25 < *(int *)((long)param_2 + 0x9c)) {
              puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar25 * 0x18);
              *(int *)(param_2 + 0x13) = iVar25 + 1;
              *puVar33 = uVar36;
              *(undefined2 *)(puVar33 + 2) = 0;
              *(undefined4 *)(puVar33 + 4) = uVar27;
              *(undefined4 *)(puVar33 + 8) = uVar28;
              *(undefined4 *)(puVar33 + 0xc) = uVar3;
              *(undefined8 *)(puVar33 + 0x10) = 0;
              puVar33[1] = 0;
            }
            else {
              growOp3(param_2);
            }
          }
          puVar38 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (puVar38 != (undefined8 *)0x0) {
            puVar38[8] = 0;
            puVar38[1] = 0;
            *puVar38 = 0;
            puVar38[3] = 0;
            puVar38[2] = 0;
            puVar38[5] = 0;
            puVar38[4] = 0;
            puVar38[7] = 0;
            puVar38[6] = 0;
            *(undefined1 *)puVar38 = 0x35;
            *(undefined2 *)((long)puVar38 + 0x32) = 0xffff;
            exprSetHeight();
            if (*(int *)(*param_1 + 0x94) < *(int *)(puVar38 + 5)) {
              sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
            }
            puVar38[2] = *(undefined8 *)(*plVar57 + 0x10);
            puVar32 = (undefined8 *)sqlite3DbMallocRawNN(lVar37,0x49);
            if (puVar32 == (undefined8 *)0x0) {
              puVar38[3] = 0;
            }
            else {
              puVar32[8] = 0;
              puVar32[1] = 0;
              *puVar32 = 0;
              puVar32[3] = 0;
              puVar32[2] = 0;
              *(undefined1 *)puVar32 = 0xaf;
              *(undefined1 *)(puVar32 + 9) = 0;
              puVar32[1] = puVar32 + 9;
              puVar32[5] = 0;
              puVar32[4] = 0;
              puVar32[7] = 0;
              puVar32[6] = 0;
              *(undefined4 *)(puVar32 + 5) = 1;
              *(undefined2 *)((long)puVar32 + 0x32) = 0xffff;
              puVar38[3] = puVar32;
              *(int *)((long)puVar32 + 0x2c) = iVar13 + 1 + (int)uVar60;
              sqlite3ExprIfFalse(param_1,puVar38,param_5[6],0x10);
            }
            puVar38[2] = 0;
            sqlite3ExprDeleteNN(lVar37,puVar38);
          }
        }
LAB_010c5f68:
        bVar1 = 1 < uVar60;
        uVar60 = uVar60 - 1;
      } while (bVar1);
    }
  }
  lVar37 = 0;
  goto LAB_010c6f58;
  while (bVar1 = 2 < (long)uVar46, uVar46 = uVar46 - 1, bVar1) {
LAB_010c7558:
    pbVar35 = pbVar35 + -1;
    if (0x41 < *pbVar35) goto LAB_010c7574;
  }
LAB_010c7570:
  uVar46 = 1;
LAB_010c7574:
  sqlite3VdbeAddOp4(param_1[2],0x5e,iVar15,uVar46,0,pbVar54,uVar46 & 0xffffffff);
LAB_010c7584:
  if ((*(ushort *)(lVar55 + 0x2e) == 0) || (uVar61 != *(ushort *)(lVar55 + 0x2e))) {
    if (iVar25 != 0) {
      sqlite3VdbeAddOp2(param_2,0x46,1,iVar25);
    }
    uVar30 = 4;
    if (!bVar11) {
      uVar30 = 0;
    }
    iVar13 = 0;
    uVar30 = uVar30 | uVar26 << 1 | uVar16;
    uVar36 = *(undefined1 *)((long)&sqlite3WhereCodeOneLoopStart_aStartOp + (ulong)uVar30);
    if ((uVar30 == 6) && ((*(uint *)(lVar55 + 0x28) >> 0x14 & 1) != 0)) {
      iVar13 = sqlite3VdbeAddOp1(param_2,0x7a,(long)(**(short **)(lVar41 + 0x10) + 9) / 10);
    }
    sqlite3VdbeAddOp4Int(param_2,uVar36,iVar14,uVar27,local_14c,uVar61);
    if (iVar25 != 0) {
      sqlite3VdbeAddOp2(param_2,0xb,0,(int)param_2[0x13] + 2);
      uVar30 = 2;
      if (1 < uVar61) {
        uVar30 = 6;
      }
      sqlite3VdbeAddOp4Int
                (param_2,*(undefined1 *)
                          ((long)&sqlite3WhereCodeOneLoopStart_aStartOp + (ulong)(uVar30 | uVar16)),
                 iVar14,uVar27,local_14c,uVar61 - uVar26);
    }
    if (local_180 != (long *)0x0) {
      pcVar23 = *(char **)(*local_180 + 0x18);
      if (iVar13 == 0) {
        iVar13 = 0;
      }
      else {
        param_5[0xf] = (int)param_2[0x13];
      }
      goto LAB_010c776c;
    }
LAB_010c7728:
    uVar52 = (uint)uVar7;
    if (!bVar10) {
      if (iVar25 == 0) {
        sqlite3VdbeAddOp2(param_2,0x49,0,local_14c + uVar52);
        local_1ac = 0;
      }
      uVar52 = uVar52 + 1;
    }
  }
  else {
    if (local_180 == (long *)0x0) {
      iVar13 = 0;
      goto LAB_010c7728;
    }
    iVar13 = 0;
    pcVar23 = *(char **)(*local_180 + 0x18);
LAB_010c776c:
    uVar26 = (uint)uVar7;
    codeExprOrVector(param_1,pcVar23,local_14c + uVar26,uVar52);
    uVar7 = *(ushort *)((long)local_180 + 0x12);
    if ((uVar7 >> 8 & 1) != 0) {
      if (*(char *)(*param_2 + 99) == '\0') {
        puVar33 = (undefined1 *)(param_2[0x12] + (long)(int)param_2[0x13] * 0x18 + -0x18);
      }
      else {
        puVar33 = &sqlite3VdbeGetOp_dummy;
      }
      uVar61 = param_5[0xb];
      *(ushort *)(puVar33 + 2) = (ushort)uVar61 & 1;
      *(uint *)(puVar33 + 0xc) = uVar61 >> 1;
    }
    if (((uVar7 >> 7 & 1) == 0) && (iVar15 = sqlite3ExprCanBeNull(pcVar23), iVar15 != 0)) {
      sqlite3VdbeAddOp2(param_2,0x32,local_14c + uVar26,uVar27);
    }
    if (local_168 != (undefined8 *)0x0) {
      updateRangeAffinityStr(pcVar23,uVar52,local_168);
      codeApplyAffinity(param_1,local_14c + uVar26,uVar52,local_168);
    }
    cVar44 = *pcVar23;
    uVar52 = uVar52 + uVar26;
    if (cVar44 == -0x51) {
      cVar44 = pcVar23[2];
    }
    if (cVar44 == -0x50) {
LAB_010c7868:
      if (**(int **)(pcVar23 + 0x20) < 2) goto LAB_010c7878;
      local_1ac = 1;
    }
    else {
      if (cVar44 == -0x77) {
        pcVar23 = *(char **)(pcVar23 + 0x20);
        goto LAB_010c7868;
      }
LAB_010c7878:
      disableTerm(param_5,local_180);
    }
  }
  if (local_160 != (byte *)0x0) {
    if (lVar37 == 0) {
LAB_010c78dc:
      if (sqlite3Config != 0) {
        iVar15 = (*DAT_01118580)(local_160);
        sqlite3Stat = sqlite3Stat - iVar15;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(local_160);
    }
    else if (*(long *)(lVar37 + 0x2f8) == 0) {
      if (*(byte **)(lVar37 + 0x1e8) <= local_160) goto LAB_010c78dc;
      if (local_160 < *(byte **)(lVar37 + 0x1d8)) {
        if (local_160 < *(byte **)(lVar37 + 0x1e0)) goto LAB_010c78dc;
        *(undefined8 *)local_160 = *(undefined8 *)(lVar37 + 0x1c0);
        *(byte **)(lVar37 + 0x1c0) = local_160;
      }
      else {
        *(undefined8 *)local_160 = *(undefined8 *)(lVar37 + 0x1d0);
        *(byte **)(lVar37 + 0x1d0) = local_160;
      }
    }
    else {
      measureAllocationSize(lVar37,local_160);
    }
  }
  if (local_168 != (undefined8 *)0x0) {
    if (lVar37 == 0) {
LAB_010c7970:
      if (sqlite3Config != 0) {
        iVar15 = (*DAT_01118580)(local_168);
        sqlite3Stat = sqlite3Stat - iVar15;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(local_168);
    }
    else if (*(long *)(lVar37 + 0x2f8) == 0) {
      if (*(undefined8 **)(lVar37 + 0x1e8) <= local_168) goto LAB_010c7970;
      if (local_168 < *(undefined8 **)(lVar37 + 0x1d8)) {
        if (local_168 < *(undefined8 **)(lVar37 + 0x1e0)) goto LAB_010c7970;
        *local_168 = *(undefined8 *)(lVar37 + 0x1c0);
        *(undefined8 **)(lVar37 + 0x1c0) = local_168;
      }
      else {
        *local_168 = *(undefined8 *)(lVar37 + 0x1d0);
        *(undefined8 **)(lVar37 + 0x1d0) = local_168;
      }
    }
    else {
      measureAllocationSize(lVar37,local_168);
    }
  }
  if (param_5[0xf] == 0) {
    param_5[0xf] = (int)param_2[0x13];
  }
  if (uVar52 != 0) {
    if (iVar25 != 0) {
      sqlite3VdbeAddOp2(param_2,0x14,iVar25,(int)param_2[0x13] + 3);
    }
    sqlite3VdbeAddOp4Int
              (param_2,*(undefined1 *)
                        ((long)&sqlite3WhereCodeOneLoopStart_aEndOp +
                        (ulong)(local_1ac | uVar16 << 1)),iVar14,uVar27,local_14c,uVar52);
    if (iVar13 != 0) {
      if (*(char *)(*param_2 + 99) == '\0') {
        iVar15 = (int)param_2[0x13] + -1;
        if (-1 < iVar13) {
          iVar15 = iVar13;
        }
        puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar15 * 0x18);
      }
      else {
        puVar33 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar33 + 8) = (int)param_2[0x13];
    }
  }
  if (iVar25 != 0) {
    sqlite3VdbeAddOp2(param_2,0x12,iVar25,(int)param_2[0x13] + 2);
    sqlite3VdbeAddOp4Int
              (param_2,*(undefined1 *)
                        ((long)&sqlite3WhereCodeOneLoopStart_aEndOp + (ulong)(uVar50 | uVar16 << 1))
               ,iVar14,uVar27,local_14c,uVar52 + uVar50);
  }
  uVar16 = *(uint *)(lVar55 + 0x28);
  if ((uVar16 >> 0x12 & 1) != 0) {
    sqlite3VdbeAddOp3(param_2,0x7b,iVar14,uVar60,uVar60);
    uVar16 = *(uint *)(lVar55 + 0x28);
  }
  if (((uVar16 >> 6 & 1) == 0) || ((*(ushort *)(param_3 + 0x3c) >> 5 & 1) != 0)) {
    lVar37 = lVar41;
    if (*(char *)(*(long *)(lVar41 + 0x18) + 0x30) < '\0') {
      if (iVar29 != iVar14) {
        plVar57 = (long *)(*(long *)(lVar41 + 0x18) + 0x10);
        do {
          lVar48 = *plVar57;
          plVar57 = (long *)(lVar48 + 0x28);
        } while ((*(ushort *)(lVar48 + 99) & 3) != 2);
        uVar16 = sqlite3GetTempRange(param_1,*(undefined2 *)(lVar48 + 0x5e));
        if (*(short *)(lVar48 + 0x5e) == 0) {
          uVar60 = 0;
        }
        else {
          uVar46 = 0;
          do {
            if ((ulong)*(ushort *)(lVar41 + 0x60) != 0) {
              uVar60 = 0;
              do {
                if (*(short *)(*(long *)(lVar48 + 8) + uVar46 * 2) ==
                    *(short *)(*(long *)(lVar41 + 8) + uVar60 * 2)) {
                  iVar13 = (int)(short)uVar60;
                  goto LAB_010c7bd0;
                }
                uVar60 = uVar60 + 1;
              } while (*(ushort *)(lVar41 + 0x60) != uVar60);
            }
            iVar13 = -1;
LAB_010c7bd0:
            iVar25 = (int)param_2[0x13];
            if (iVar25 < *(int *)((long)param_2 + 0x9c)) {
              puVar39 = (undefined4 *)(param_2[0x12] + (long)iVar25 * 0x18);
              *(int *)(param_2 + 0x13) = iVar25 + 1;
              *puVar39 = 0x5c;
              puVar39[1] = iVar14;
              puVar39[2] = iVar13;
              puVar39[3] = (int)uVar46 + uVar16;
              *(undefined8 *)(puVar39 + 4) = 0;
            }
            else {
              growOp3(param_2,0x5c,iVar14,iVar13,uVar46 + uVar16);
            }
            uVar60 = (ulong)*(ushort *)(lVar48 + 0x5e);
            uVar46 = uVar46 + 1;
          } while (uVar46 < uVar60);
        }
        sqlite3VdbeAddOp4Int(param_2,0x1e,iVar29,iVar9,(ulong)uVar16,uVar60);
      }
    }
    else {
      codeDeferredSeek(param_3,lVar41,iVar29,iVar14);
    }
  }
  else {
    lVar37 = 0;
  }
  if (*param_5 == 0) {
    if ((*(ushort *)(param_3 + 0x3c) >> 5 & 1) == 0) {
      whereIndexExprTrans(lVar41,iVar29,iVar14,param_3);
    }
    if (*(long *)(lVar41 + 0x48) != 0) {
      whereApplyPartialIndexConstraints(*(long *)(lVar41 + 0x48),iVar29,param_3 + 0x68);
    }
  }
  uVar16 = *(uint *)(lVar55 + 0x28);
  if ((uVar16 >> 0xc & 1) == 0) {
    if ((uVar53 & 1) == 0) {
      uVar36 = 5;
    }
    else {
      uVar36 = 4;
    }
  }
  else {
    uVar36 = 0xb3;
  }
  *(undefined1 *)((long)param_5 + 0x35) = uVar36;
  param_5[0xe] = iVar14;
  *(byte *)((long)param_5 + 0x36) = (byte)(uVar16 >> 0x10) & 1;
  if ((uVar16 & 0xf) == 0) {
    *(undefined1 *)((long)param_5 + 0x37) = 1;
  }
LAB_010c6f58:
  uVar16 = 1;
  if (lVar37 == 0) {
    uVar16 = 2;
  }
  do {
    if (*(int *)(param_3 + 0x7c) < 1) goto LAB_010c72c4;
    plVar57 = *(long **)(param_3 + 0x88);
    uVar26 = 0;
    iVar14 = *(int *)(param_3 + 0x7c) + 1;
    do {
      uVar7 = *(ushort *)((long)plVar57 + 0x12);
      if ((uVar7 & 6) == 0) {
        if ((*(ulong *)(param_5 + 0x16) & plVar57[6]) == 0) {
          lVar55 = *plVar57;
          if (((*(byte *)(lVar51 + 0x44) >> 3 & 1) == 0) || ((*(byte *)(lVar55 + 4) & 1) != 0)) {
            if (uVar16 == 1) {
              local_f8 = param_5[1];
              local_d0 = 0;
              uStack_cf = 0;
              uStack_cd = 0;
              sStack_cc = 0;
              uStack_ca = 0;
              local_f0 = (code *)0x0;
              lStack_d8 = 0;
              local_e0 = 0;
              pcStack_e8 = exprIdxCover;
              local_100 = lVar37;
              uStack_c8 = &local_100;
              if (lVar55 != 0) {
                walkExpr(&local_f0,lVar55);
                if (sStack_cc != 0) {
                  uVar26 = 2;
                  goto LAB_010c6fac;
                }
              }
LAB_010c703c:
              uVar7 = *(ushort *)((long)plVar57 + 0x12);
              if ((uVar7 >> 0xc & 1) != 0) {
                uVar61 = 3;
                if (uVar26 != 0) {
                  uVar61 = uVar26;
                }
                uVar26 = uVar61;
                goto LAB_010c6fac;
              }
            }
            else if (uVar16 < 3) goto LAB_010c703c;
            if (((uVar7 >> 9 & 1) == 0) || (uVar61 = param_5[0xb], uVar61 == 0)) {
              sqlite3ExprIfFalse(param_1,lVar55,iVar9,0x10);
            }
            else {
              iVar13 = (int)param_2[0x13];
              uVar36 = 0x12;
              if ((uVar61 & 1) != 0) {
                uVar36 = 0x14;
              }
              if (iVar13 < *(int *)((long)param_2 + 0x9c)) {
                puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar13 * 0x18);
                *(int *)(param_2 + 0x13) = iVar13 + 1;
                *puVar33 = uVar36;
                *(undefined2 *)(puVar33 + 2) = 0;
                *(uint *)(puVar33 + 4) = uVar61 >> 1;
                puVar33[1] = 0;
                *(undefined8 *)(puVar33 + 8) = 0;
                *(undefined8 *)(puVar33 + 0x10) = 0;
              }
              else {
                iVar13 = growOp3();
              }
              sqlite3ExprIfFalse(param_1,lVar55,iVar9,0x10);
              if (iVar13 != 0) {
                puVar33 = &sqlite3VdbeGetOp_dummy;
                if (*(char *)(*param_2 + 99) == '\0') {
                  iVar25 = (int)param_2[0x13] + -1;
                  if (-1 < iVar13) {
                    iVar25 = iVar13;
                  }
                  puVar33 = (undefined1 *)(param_2[0x12] + (long)iVar25 * 0x18);
                }
                *(int *)(puVar33 + 8) = (int)param_2[0x13];
              }
            }
            *(ushort *)((long)plVar57 + 0x12) = *(ushort *)((long)plVar57 + 0x12) | 4;
          }
        }
        else {
          *(byte *)(param_3 + 0x44) = *(byte *)(param_3 + 0x44) | 2;
        }
      }
LAB_010c6fac:
      iVar14 = iVar14 + -1;
      plVar57 = plVar57 + 7;
    } while (1 < iVar14);
    uVar16 = uVar26;
  } while (uVar26 != 0);
  if (0 < *(int *)(param_3 + 0x7c)) {
    plVar57 = *(long **)(param_3 + 0x88);
    iVar14 = *(int *)(param_3 + 0x7c);
    do {
      if ((*(ushort *)((long)plVar57 + 0x12) & 6) == 0) {
        if (((((*(ushort *)((long)plVar57 + 0x14) & 0x82) != 0) &&
             ((*(ushort *)((long)plVar57 + 0x14) >> 0xb & 1) != 0)) &&
            (*(int *)((long)plVar57 + 0x1c) == iVar29)) &&
           ((*(byte *)(lVar51 + 0x44) >> 3 & 1) == 0)) {
          local_f0 = (code *)(param_3 + 0x68);
          lVar37 = *plVar57;
          local_e0 = 0;
          lStack_d8 = 0;
          local_d0 = 0;
          sStack_cc = 0x83;
          uStack_ca = 0;
          uStack_c8._0_4_ = 0;
          uStack_cf = 0x101;
          pcStack_e8 = local_f0;
          uStack_c8._4_4_ = iVar29;
          if ((int)plVar57[4] != -2) {
            local_98 = (undefined2)plVar57[4];
            puVar38 = (undefined8 *)whereScanNext(&local_f0);
            if (puVar38 != (undefined8 *)0x0) {
              puVar32 = (undefined8 *)0x0;
              do {
                puVar59 = puVar32;
                if ((puVar38[5] & param_6) == 0) {
                  puVar59 = puVar38;
                  if ((puVar38[5] == 0) && ((*(ushort *)((long)puVar38 + 0x14) & 0x82) != 0))
                  goto LAB_010c7244;
                  if (puVar32 != (undefined8 *)0x0) {
                    puVar59 = puVar32;
                  }
                }
                puVar38 = (undefined8 *)whereScanNext(&local_f0);
                puVar32 = puVar59;
              } while (puVar38 != (undefined8 *)0x0);
              if (puVar59 != (undefined8 *)0x0) {
LAB_010c7244:
                uStack_c8 = (long *)CONCAT44(uStack_c8._4_4_,(undefined4)uStack_c8);
                if (((*(ushort *)((long)puVar59 + 0x12) >> 2 & 1) == 0) &&
                   (((plVar34 = (long *)*puVar59, (*(ushort *)((long)puVar59 + 0x14) & 1) == 0 ||
                     ((*(byte *)((long)plVar34 + 5) >> 3 & 1) == 0)) ||
                    (uStack_c8 = (long *)CONCAT44(uStack_c8._4_4_,(undefined4)uStack_c8),
                    **(int **)(plVar34[4] + 0x20) < 2)))) {
                  lVar55 = plVar34[4];
                  lStack_b8 = plVar34[7];
                  lStack_c0 = plVar34[6];
                  local_b0 = plVar34[8];
                  lStack_d8 = plVar34[3];
                  uStack_c8._0_4_ = (undefined4)plVar34[5];
                  uStack_c8._4_4_ = (int)((ulong)plVar34[5] >> 0x20);
                  local_d0 = (undefined1)lVar55;
                  uStack_cf = (undefined2)((ulong)lVar55 >> 8);
                  uStack_cd = (undefined1)((ulong)lVar55 >> 0x18);
                  sStack_cc = (short)((ulong)lVar55 >> 0x20);
                  uStack_ca = (undefined2)((ulong)lVar55 >> 0x30);
                  pcStack_e8 = (code *)plVar34[1];
                  local_f0 = (code *)*plVar34;
                  local_e0 = *(undefined8 *)(lVar37 + 0x10);
                  sqlite3ExprIfFalse(param_1,&local_f0,iVar9,0x10);
                  *(ushort *)((long)puVar59 + 0x12) = *(ushort *)((long)puVar59 + 0x12) | 4;
                }
              }
              goto LAB_010c7178;
            }
          }
        }
      }
LAB_010c7178:
      iVar13 = iVar14 + -1;
      plVar57 = plVar57 + 7;
      bVar1 = 0 < iVar14;
      iVar14 = iVar13;
    } while (iVar13 != 0 && bVar1);
  }
LAB_010c72c4:
  iVar29 = *param_5;
  if (iVar29 != 0) {
    iVar14 = (int)param_2[0x13];
    param_5[7] = iVar14;
    if (iVar14 < *(int *)((long)param_2 + 0x9c)) {
      puVar38 = (undefined8 *)(param_2[0x12] + (long)iVar14 * 0x18);
      *(int *)(param_2 + 0x13) = iVar14 + 1;
      *puVar38 = 0x100000046;
      *(int *)(puVar38 + 1) = iVar29;
      *(undefined4 *)((long)puVar38 + 0xc) = 0;
      puVar38[2] = 0;
    }
    else {
      growOp3(param_2,0x46,1,iVar29,0);
    }
    iVar29 = *(int *)(param_3 + 0x7c);
    if (0 < iVar29) {
      puVar38 = *(undefined8 **)(param_3 + 0x88);
      iVar14 = 0;
      do {
        if (((*(ushort *)((long)puVar38 + 0x12) & 6) == 0) &&
           ((*(ulong *)(param_5 + 0x16) & puVar38[6]) == 0)) {
          sqlite3ExprIfFalse(param_1,*puVar38,iVar9,0x10);
          *(ushort *)((long)puVar38 + 0x12) = *(ushort *)((long)puVar38 + 0x12) | 4;
          iVar29 = *(int *)(param_3 + 0x7c);
        }
        iVar14 = iVar14 + 1;
        puVar38 = puVar38 + 7;
      } while (iVar14 < iVar29);
    }
  }
  return *(ulong *)(param_5 + 0x16);
}

