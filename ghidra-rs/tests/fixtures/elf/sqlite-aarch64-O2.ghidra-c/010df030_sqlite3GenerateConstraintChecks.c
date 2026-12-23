
/* WARNING: Type propagation algorithm not settling */

void sqlite3GenerateConstraintChecks
               (long *param_1,undefined8 *param_2,long param_3,undefined4 param_4,int param_5,
               uint param_6,int param_7,char param_8,byte param_9,undefined4 param_10,
               undefined4 *param_11,long param_12,long *param_13)

{
  ushort *puVar1;
  ushort *puVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  int iVar7;
  int iVar8;
  undefined4 uVar9;
  int iVar10;
  uint uVar11;
  char cVar12;
  byte bVar13;
  undefined1 uVar14;
  undefined2 uVar15;
  uint uVar16;
  bool bVar17;
  bool bVar18;
  bool bVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  ____u8 dest;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  byte *pbVar26;
  long *plVar27;
  uint uVar28;
  int iVar29;
  long lVar30;
  undefined8 *puVar31;
  undefined8 *puVar32;
  undefined1 *puVar33;
  undefined4 *puVar34;
  ulong uVar35;
  uint *puVar36;
  long *plVar37;
  uint *puVar38;
  long lVar39;
  long lVar40;
  ushort *puVar41;
  ulong uVar42;
  long lVar43;
  long lVar44;
  byte *pbVar45;
  ushort *puVar46;
  byte *pbVar47;
  ulong uVar48;
  ulong uVar49;
  int iVar50;
  int iVar51;
  int *piVar52;
  ulong uVar53;
  long *plVar54;
  long lVar55;
  usize len;
  int iVar56;
  int iVar57;
  long lVar58;
  int *piVar59;
  undefined4 uVar60;
  undefined8 uVar61;
  short sVar62;
  short sVar63;
  short sVar64;
  short sVar65;
  short sVar66;
  short sVar68;
  short sVar69;
  undefined8 uVar67;
  short sVar70;
  short sVar71;
  short sVar74;
  uint5 uVar72;
  ushort uVar75;
  short sVar76;
  ushort uVar77;
  undefined8 uVar73;
  short sVar78;
  short sVar79;
  short sVar81;
  short sVar82;
  short sVar83;
  undefined8 uVar80;
  short sVar84;
  long local_198;
  int local_18c;
  uint local_188;
  undefined4 local_184;
  int local_180;
  uint local_15c;
  int local_138;
  int local_110;
  int local_e8;
  long local_e0;
  uint local_d4;
  int local_bc;
  undefined8 local_b0;
  code *pcStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  long lStack_88;
  
  lVar30 = *param_1;
  plVar54 = (long *)param_1[2];
  if ((*(uint *)(param_2 + 6) >> 7 & 1) == 0) {
    local_e0 = 0;
    uVar28 = 1;
  }
  else {
    plVar37 = param_2 + 2;
    do {
      local_e0 = *plVar37;
      plVar37 = (long *)(local_e0 + 0x28);
    } while ((*(ushort *)(local_e0 + 99) & 3) != 2);
    uVar28 = (uint)*(ushort *)(local_e0 + 0x5e);
  }
  local_d4 = (uint)param_9;
  if ((*(uint *)(param_2 + 6) >> 0xb & 1) != 0) {
    sVar62 = *(short *)((long)param_2 + 0x36);
    iVar56 = 0;
    local_bc = 0;
    bVar17 = false;
    bVar13 = 1;
LAB_010df400:
    if (0 < sVar62) {
      lVar55 = 0;
      uVar42 = 0;
      do {
        lVar58 = param_2[1];
        puVar31 = (undefined8 *)(lVar58 + uVar42 * 0x10);
        uVar23 = *(byte *)(puVar31 + 1) & 0xf;
        if (((*(byte *)(puVar31 + 1) & 0xf) != 0) &&
           (uVar42 != (long)*(short *)((long)param_2 + 0x34))) {
          uVar75 = *(ushort *)((long)puVar31 + 0xe);
          if ((bool)(bVar17 | (uVar75 & 0x60) == 0)) {
            if (((param_12 == 0) || ((uVar75 & 0x60) != 0)) ||
               (-1 < *(int *)(param_12 + uVar42 * 4))) {
              uVar24 = 2;
              if (uVar23 != 0xb) {
                uVar24 = uVar23;
              }
              if (local_d4 != 0xb) {
                uVar24 = local_d4;
              }
              if (uVar24 == 5) {
                if ((bVar17) || (*(short *)((long)puVar31 + 0xc) == 0)) {
                  uVar24 = 2;
                }
                else {
                  uVar24 = 5;
                }
              }
              else if ((bool)((uVar75 & 0x60) == 0 & (bVar13 ^ 1))) goto LAB_010df420;
              uVar77 = (ushort)uVar42;
              uVar75 = uVar77;
              if ((((uint)uVar42 >> 0xf & 1) == 0) && ((*(uint *)(param_2 + 6) >> 5 & 1) != 0)) {
                if (uVar77 == 0) {
                  uVar75 = 0;
                }
                else {
                  if (uVar42 < 5) {
                    lVar43 = 0;
                    uVar75 = 0;
                  }
                  else {
                    if (uVar42 < 0x11) {
                      lVar43 = 0;
                      uVar75 = 0;
                    }
                    else {
                      uVar61 = 0;
                      uVar67 = 0;
                      uVar73 = 0;
                      uVar80 = 0;
                      puVar41 = (ushort *)(lVar58 + 0x8e);
                      uVar35 = 0x10;
                      if ((uVar42 & 0xf) != 0) {
                        uVar35 = uVar42 & 0xf;
                      }
                      lVar43 = uVar42 - uVar35;
                      uVar53 = uVar42;
                      do {
                        uVar53 = uVar53 - 0x10;
                        uVar75 = *puVar41;
                        puVar2 = puVar41 + 8;
                        puVar46 = puVar41 + 0x10;
                        puVar3 = puVar41 + 0x18;
                        puVar1 = puVar41 + 0x20;
                        puVar4 = puVar41 + 0x28;
                        puVar5 = puVar41 + 0x30;
                        puVar6 = puVar41 + 0x38;
                        sVar63 = (ushort)(~(byte)(puVar41[-0x40] >> 5) & 1) + (short)uVar61;
                        sVar64 = (ushort)(~((byte)puVar41[-0x38] >> 5) & 1) +
                                 (short)((ulong)uVar61 >> 0x10);
                        sVar65 = (ushort)(~((byte)puVar41[-0x30] >> 5) & 1) +
                                 (short)((ulong)uVar61 >> 0x20);
                        sVar66 = (ushort)(~(byte)(puVar41[-0x28] >> 5) & 1) +
                                 (short)((ulong)uVar61 >> 0x30);
                        uVar61 = CONCAT26(sVar66,CONCAT24(sVar65,CONCAT22(sVar64,sVar63)));
                        sVar68 = (ushort)(~(byte)(puVar41[-0x20] >> 5) & 1) + (short)uVar67;
                        sVar69 = (ushort)(~((byte)puVar41[-0x18] >> 5) & 1) +
                                 (short)((ulong)uVar67 >> 0x10);
                        sVar70 = (ushort)(~((byte)puVar41[-0x10] >> 5) & 1) +
                                 (short)((ulong)uVar67 >> 0x20);
                        sVar71 = (ushort)(~((byte)puVar41[-8] >> 5) & 1) +
                                 (short)((ulong)uVar67 >> 0x30);
                        uVar67 = CONCAT26(sVar71,CONCAT24(sVar70,CONCAT22(sVar69,sVar68)));
                        puVar41 = puVar41 + 0x80;
                        sVar74 = (ushort)(~(byte)(uVar75 >> 5) & 1) + (short)uVar73;
                        sVar76 = (ushort)(~(byte)(*puVar2 >> 5) & 1) +
                                 (short)((ulong)uVar73 >> 0x10);
                        sVar78 = (ushort)(~(byte)(*puVar46 >> 5) & 1) +
                                 (short)((ulong)uVar73 >> 0x20);
                        sVar79 = (ushort)(~(byte)(*puVar3 >> 5) & 1) +
                                 (short)((ulong)uVar73 >> 0x30);
                        uVar73 = CONCAT26(sVar79,CONCAT24(sVar78,CONCAT22(sVar76,sVar74)));
                        sVar81 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar80;
                        sVar82 = (ushort)(~(byte)(*puVar4 >> 5) & 1) +
                                 (short)((ulong)uVar80 >> 0x10);
                        sVar84 = (ushort)(~(byte)(*puVar5 >> 5) & 1) +
                                 (short)((ulong)uVar80 >> 0x20);
                        sVar83 = (ushort)(~(byte)(*puVar6 >> 5) & 1) +
                                 (short)((ulong)uVar80 >> 0x30);
                        uVar80 = CONCAT26(sVar83,CONCAT24(sVar84,CONCAT22(sVar82,sVar81)));
                      } while (uVar35 != uVar53);
                      uVar75 = sVar74 + sVar63 + sVar76 + sVar64 + sVar78 + sVar65 + sVar79 + sVar66
                               + sVar81 + sVar68 + sVar82 + sVar69 + sVar84 + sVar70 +
                               sVar83 + sVar71;
                      if (uVar35 < 5) goto LAB_010df648;
                    }
                    puVar41 = (ushort *)(lVar58 + lVar43 * 0x10 + 0x2e);
                    uVar53 = (ulong)uVar75;
                    uVar35 = 4;
                    if ((uVar42 & 3) != 0) {
                      uVar35 = uVar42 & 3;
                    }
                    lVar39 = lVar43 + lVar55;
                    lVar43 = uVar42 - uVar35;
                    lVar39 = uVar35 + lVar39;
                    do {
                      puVar1 = puVar41 + -0x10;
                      puVar46 = puVar41 + -8;
                      lVar39 = lVar39 + 4;
                      puVar2 = puVar41 + 8;
                      uVar75 = *puVar41;
                      puVar41 = puVar41 + 0x20;
                      uVar72 = CONCAT14(~(byte)(uVar75 >> 5),
                                        (uint)(CONCAT12(~(byte)(*puVar46 >> 5),
                                                        (ushort)(~(byte)(*puVar1 >> 5) & 1)) &
                                              0x1ffff)) & 0x1ffffffff;
                      sVar63 = (short)uVar72 + (short)uVar53;
                      sVar64 = (short)(uVar72 >> 0x10) + (short)(uVar53 >> 0x10);
                      sVar65 = (ushort)(byte)(uVar72 >> 0x20) + (short)(uVar53 >> 0x20);
                      sVar66 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar53 >> 0x30);
                      uVar53 = CONCAT26(sVar66,CONCAT24(sVar65,CONCAT22(sVar64,sVar63)));
                    } while (lVar39 != 0);
                    uVar75 = sVar63 + sVar64 + sVar65 + sVar66;
                  }
LAB_010df648:
                  lVar39 = lVar43 + lVar55;
                  puVar41 = (ushort *)(lVar58 + lVar43 * 0x10 + 0xe);
                  do {
                    bVar18 = lVar39 != -1;
                    lVar39 = lVar39 + 1;
                    uVar75 = ((*puVar41 >> 5 ^ 0xffff) & 1) + uVar75;
                    puVar41 = puVar41 + 8;
                  } while (bVar18);
                }
                if ((*(ushort *)(lVar58 + ((long)(uVar42 << 0x10) >> 0x10) * 0x10 + 0xe) >> 5 & 1)
                    != 0) {
                  uVar75 = (uVar77 - uVar75) + *(short *)(param_2 + 7);
                }
              }
              iVar21 = param_6 + 1 + (int)(short)uVar75;
              if (uVar24 < 3) {
                if (uVar24 != 1) {
                  if (uVar24 != 2) goto LAB_010df7f4;
                  plVar37 = param_1;
                  if ((long *)param_1[0x14] != (long *)0x0) {
                    plVar37 = (long *)param_1[0x14];
                  }
                  *(undefined1 *)((long)plVar37 + 0x21) = 1;
                }
              }
              else if (uVar24 != 3) {
                if (uVar24 != 5) {
LAB_010df7f4:
                  iVar20 = (int)plVar54[0x13];
                  if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
                    puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar20 * 0x18);
                    *(int *)(plVar54 + 0x13) = iVar20 + 1;
                    *puVar34 = 0x32;
                    puVar34[1] = iVar21;
                    *(undefined8 *)(puVar34 + 4) = 0;
                    puVar34[2] = param_10;
                    puVar34[3] = 0;
                  }
                  else {
                    growOp3(plVar54,0x32,iVar21,param_10,0);
                  }
                  goto LAB_010df420;
                }
                iVar20 = (int)plVar54[0x13];
                if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
                  puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar20 * 0x18);
                  *(int *)(plVar54 + 0x13) = iVar20 + 1;
                  *puVar34 = 0x33;
                  puVar34[1] = iVar21;
                  *(undefined8 *)(puVar34 + 2) = 0;
                  *(undefined8 *)(puVar34 + 4) = 0;
                  uVar75 = *(ushort *)((long)puVar31 + 0xc);
                  if (uVar75 != 0) goto LAB_010df87c;
LAB_010df888:
                  uVar61 = 0;
                }
                else {
                  iVar20 = growOp3(plVar54,0x33,iVar21,0,0);
                  uVar75 = *(ushort *)((long)puVar31 + 0xc);
                  if (uVar75 == 0) goto LAB_010df888;
LAB_010df87c:
                  if (((*(char *)((long)param_2 + 0x3f) != '\0') ||
                      (piVar52 = (int *)param_2[10], piVar52 == (int *)0x0)) ||
                     (*piVar52 < (int)(uint)uVar75)) goto LAB_010df888;
                  uVar61 = *(undefined8 *)(piVar52 + (ulong)uVar75 * 6 + -4);
                }
                sqlite3ExprCodeCopy(param_1,uVar61,iVar21);
                puVar33 = &sqlite3VdbeGetOp_dummy;
                if (*(char *)(*plVar54 + 99) == '\0') {
                  iVar21 = (int)plVar54[0x13] + -1;
                  if (-1 < iVar20) {
                    iVar21 = iVar20;
                  }
                  puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar21 * 0x18);
                }
                *(int *)(puVar33 + 8) = (int)plVar54[0x13];
                local_bc = local_bc + 1;
                goto LAB_010df420;
              }
              puVar31 = (undefined8 *)sqlite3MPrintf(lVar30,"%s.%s",*param_2,*puVar31);
              iVar20 = (int)plVar54[0x13];
              if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
                puVar32 = (undefined8 *)(plVar54[0x12] + (long)iVar20 * 0x18);
                *(int *)(plVar54 + 0x13) = iVar20 + 1;
                *puVar32 = 0x51300000044;
                *(uint *)(puVar32 + 1) = uVar24;
                *(int *)((long)puVar32 + 0xc) = iVar21;
                puVar32[2] = 0;
              }
              else {
                growOp3(plVar54,0x44,0x513,uVar24,iVar21);
              }
              lVar58 = *plVar54;
              if (*(char *)(lVar58 + 99) == '\0') {
                lVar58 = plVar54[0x12] + (long)(int)plVar54[0x13] * 0x18;
                *(undefined1 *)(lVar58 + -0x17) = 0xf9;
                *(undefined8 **)(lVar58 + -8) = puVar31;
              }
              else if (puVar31 != (undefined8 *)0x0) {
                if (*(long *)(lVar58 + 0x2f8) == 0) {
                  if (puVar31 < *(undefined8 **)(lVar58 + 0x1e8)) {
                    if (puVar31 < *(undefined8 **)(lVar58 + 0x1d8)) {
                      if (puVar31 < *(undefined8 **)(lVar58 + 0x1e0)) goto LAB_010df90c;
                      *puVar31 = *(undefined8 *)(lVar58 + 0x1c0);
                      *(undefined8 **)(lVar58 + 0x1c0) = puVar31;
                    }
                    else {
                      *puVar31 = *(undefined8 *)(lVar58 + 0x1d0);
                      *(undefined8 **)(lVar58 + 0x1d0) = puVar31;
                    }
                  }
                  else {
LAB_010df90c:
                    if (sqlite3Config != 0) {
                      iVar21 = (*DAT_01118580)(puVar31);
                      sqlite3Stat = sqlite3Stat - iVar21;
                      DAT_0111a540 = DAT_0111a540 + -1;
                    }
                    (*DAT_01118570)(puVar31);
                  }
                }
                else {
                  measureAllocationSize(lVar58,puVar31);
                }
              }
              if (0 < (int)*(uint *)(plVar54 + 0x13)) {
                *(undefined2 *)(plVar54[0x12] + (ulong)*(uint *)(plVar54 + 0x13) * 0x18 + -0x16) = 1
                ;
              }
            }
          }
          else {
            iVar56 = iVar56 + 1;
          }
        }
LAB_010df420:
        uVar42 = uVar42 + 1;
        lVar55 = lVar55 + -1;
      } while (uVar42 != (long)sVar62);
    }
    if (!bVar17 && (iVar56 != 0 || local_bc != 0)) {
      bVar13 = 0;
      bVar17 = true;
      if ((0 < local_bc) && (bVar13 = 0, (*(byte *)(param_2 + 6) & 0x60) != 0)) {
        sqlite3ComputeGeneratedColumns(param_1,param_6 + 1,param_2);
        bVar13 = 0;
      }
      goto LAB_010df400;
    }
  }
  piVar52 = (int *)param_2[4];
  if (piVar52 == (int *)0x0) {
    bVar17 = false;
  }
  else if ((*(byte *)(lVar30 + 0x31) >> 1 & 1) == 0) {
    *(uint *)(param_1 + 8) = ~param_6;
    if (*piVar52 < 1) {
      bVar17 = false;
    }
    else {
      lVar55 = 0;
      bVar17 = false;
      piVar59 = piVar52 + 4;
      uVar23 = 2;
      if (local_d4 != 0xb) {
        uVar23 = local_d4;
      }
      do {
        lVar58 = *(long *)(piVar59 + -2);
        if (param_12 == 0) {
LAB_010df1a8:
          if (!bVar17) {
            sqlite3TableAffinity(plVar54,param_2,param_6 + 1);
          }
          iVar56 = *(int *)((long)param_1 + 0x44);
          *(int *)((long)param_1 + 0x44) = iVar56 + -1;
          if (lVar58 == 0) {
            cVar12 = *(char *)(lVar30 + 99);
            lVar58 = 0;
          }
          else {
            lVar58 = exprDup(lVar30,lVar58,0,0);
            cVar12 = *(char *)(lVar30 + 99);
          }
          if (cVar12 == '\0') {
            sqlite3ExprIfTrue(param_1,lVar58,iVar56 + -1,0x10);
          }
          if (lVar58 != 0) {
            sqlite3ExprDeleteNN(lVar30,lVar58);
          }
          if (uVar23 == 4) {
            iVar21 = (int)plVar54[0x13];
            if (iVar21 < *(int *)((long)plVar54 + 0x9c)) {
              puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar21 * 0x18);
              *(int *)(plVar54 + 0x13) = iVar21 + 1;
              *puVar31 = 0xb;
              puVar31[2] = 0;
              *(undefined4 *)(puVar31 + 1) = param_10;
              *(undefined4 *)((long)puVar31 + 0xc) = 0;
              uVar23 = 4;
            }
            else {
              growOp3(plVar54,0xb,0,param_10,0);
              uVar23 = 4;
            }
          }
          else {
            uVar61 = *(undefined8 *)piVar59;
            plVar37 = (long *)param_1[2];
            uVar24 = 2;
            if (uVar23 != 5) {
              uVar24 = uVar23;
            }
            if (plVar37 == (long *)0x0) {
              if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
                *(undefined1 *)((long)param_1 + 0x23) = 1;
              }
              plVar37 = (long *)sqlite3VdbeCreate();
            }
            if (uVar24 == 2) {
              plVar27 = param_1;
              if ((long *)param_1[0x14] != (long *)0x0) {
                plVar27 = (long *)param_1[0x14];
              }
              *(undefined1 *)((long)plVar27 + 0x21) = 1;
            }
            iVar21 = (int)plVar37[0x13];
            if (iVar21 < *(int *)((long)plVar37 + 0x9c)) {
              puVar31 = (undefined8 *)(plVar37[0x12] + (long)iVar21 * 0x18);
              *(int *)(plVar37 + 0x13) = iVar21 + 1;
              *puVar31 = 0x11300000045;
              *(uint *)(puVar31 + 1) = uVar24;
              *(undefined4 *)((long)puVar31 + 0xc) = 0;
              puVar31[2] = 0;
            }
            else {
              iVar21 = growOp3(plVar37,0x45,0x113,uVar24,0);
            }
            if (*(char *)(*plVar37 + 99) == '\0') {
              if (iVar21 < 0) {
                iVar21 = (int)plVar37[0x13] + -1;
              }
              vdbeChangeP4Full(plVar37,plVar37[0x12] + (long)iVar21 * 0x18,uVar61,0);
            }
            uVar23 = uVar24;
            if (0 < (int)*(uint *)(plVar37 + 0x13)) {
              *(undefined2 *)(plVar37[0x12] + (ulong)*(uint *)(plVar37 + 0x13) * 0x18 + -0x16) = 3;
            }
          }
          lVar58 = plVar54[3];
          if (*(int *)(lVar58 + 0x44) + *(int *)(lVar58 + 0x48) < 0) {
            resizeResolveLabel(lVar58,plVar54);
          }
          else {
            *(int *)(*(long *)(lVar58 + 0x50) + (long)-iVar56 * 4) = (int)plVar54[0x13];
          }
          bVar17 = true;
        }
        else {
          local_90 = 0;
          local_b0 = 0;
          uStack_98 = 0;
          uStack_a0 = 0;
          pcStack_a8 = checkConstraintExprNode;
          lStack_88 = param_12;
          if (lVar58 == 0) {
            local_90._4_2_ = 0;
          }
          else {
            walkExpr(&local_b0,lVar58);
          }
          uVar75 = local_90._4_2_ & 0xfffd;
          if (param_8 != '\0') {
            uVar75 = local_90._4_2_;
          }
          if (uVar75 != 0) goto LAB_010df1a8;
        }
        lVar55 = lVar55 + 1;
        piVar59 = piVar59 + 6;
      } while (lVar55 < *piVar52);
    }
    *(undefined4 *)(param_1 + 8) = 0;
  }
  else {
    bVar17 = false;
  }
  local_b0 = param_2[2];
  if (param_13 == (long *)0x0) {
LAB_010dfab0:
    dest = (____u8)0x0;
    bVar18 = true;
  }
  else {
    if (*param_13 == 0) {
      bVar18 = (char)param_13[5] != '\0';
      local_d4 = 4;
      if (bVar18) {
        local_d4 = 6;
      }
      plVar37 = (long *)0x0;
      if (bVar18) {
        plVar37 = param_13;
      }
      param_13 = plVar37;
      goto LAB_010dfab0;
    }
    if (local_b0 == 0) goto LAB_010dfab0;
    len = 0;
    lVar55 = 0;
    iVar56 = 0;
    lVar58 = local_b0;
    do {
      lVar58 = *(long *)(lVar58 + 0x28);
      iVar56 = iVar56 + 1;
      lVar55 = lVar55 + 0x10;
      len = len + 0x12;
    } while (lVar58 != 0);
    uVar42 = (ulong)local_b0 >> 0x20;
    local_b0 = CONCAT44((int)uVar42,iVar56);
    if (lVar30 == 0) {
      dest = (____u8)sqlite3Malloc(len);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(lVar30,len);
    }
    if (dest == (____u8)0x0) {
      return;
    }
    fastMemset(dest,0,len);
    iVar56 = 0;
    param_13[6] = (long)dest;
    plVar37 = param_13;
    do {
      if (*plVar37 == 0) break;
      lVar58 = plVar37[7];
      if (lVar58 != 0) {
        lVar39 = param_2[2];
        lVar43 = 0;
        if ((lVar39 != 0) && (lVar39 != lVar58)) {
          lVar43 = 0;
          do {
            lVar39 = *(long *)(lVar39 + 0x28);
            lVar43 = lVar43 + 1;
            if (lVar39 == 0) break;
          } while (lVar39 != lVar58);
        }
        if (dest[lVar55 + lVar43] == 0) {
          lVar58 = (long)iVar56;
          iVar56 = iVar56 + 1;
          dest[lVar55 + lVar43] = 1;
          *(long *)(dest + lVar58 * 0x10) = lVar39;
          *(int *)(dest + lVar58 * 0x10 + 8) = (int)lVar43;
        }
      }
      plVar37 = (long *)plVar37[4];
    } while (plVar37 != (long *)0x0);
    lVar58 = param_2[2];
    if (lVar58 != 0) {
      lVar43 = 0;
      do {
        if (dest[lVar55 + lVar43] == 0) {
          lVar39 = (long)iVar56;
          iVar56 = iVar56 + 1;
          *(long *)(dest + lVar39 * 0x10) = lVar58;
          *(int *)(dest + lVar39 * 0x10 + 8) = (int)lVar43;
        }
        lVar58 = *(long *)(lVar58 + 0x28);
        lVar43 = lVar43 + 1;
      } while (lVar58 != 0);
    }
    bVar18 = false;
  }
  if ((*(ulong *)(lVar30 + 0x30) & 0x6000) != 0) {
    if (((uint)*(ulong *)(lVar30 + 0x30) >> 0xd & 1) == 0) {
      if (((*(byte *)(*param_1 + 0x31) >> 6 & 1) != 0) && (*(char *)((long)param_2 + 0x3f) == '\0'))
      {
        lVar55 = param_2[0xc];
        pbVar26 = (byte *)*param_2;
        puVar36 = (uint *)(lVar55 + 0x50);
        if (*(long *)(lVar55 + 0x60) == 0) {
          puVar38 = (uint *)(lVar55 + 0x54);
        }
        else {
          bVar13 = *pbVar26;
          if (bVar13 == 0) {
            uVar23 = 0;
          }
          else {
            uVar23 = 0;
            pbVar47 = pbVar26;
            do {
              pbVar47 = pbVar47 + 1;
              uVar42 = (ulong)bVar13;
              bVar13 = *pbVar47;
              uVar23 = (uVar23 + (byte)sqlite3UpperToLower[uVar42]) * -0x61c8864f;
            } while (bVar13 != 0);
          }
          uVar24 = *puVar36;
          uVar25 = 0;
          if (uVar24 != 0) {
            uVar25 = uVar23 / uVar24;
          }
          puVar36 = (uint *)(*(long *)(lVar55 + 0x60) + (ulong)(uVar23 - uVar25 * uVar24) * 0x10);
          puVar38 = puVar36;
        }
        uVar23 = *puVar38;
        if (uVar23 != 0) {
          puVar33 = (undefined1 *)(puVar36 + 2);
LAB_010dfcdc:
          puVar33 = *(undefined1 **)puVar33;
          uVar23 = uVar23 - 1;
          pbVar47 = *(byte **)((long)puVar33 + 0x18);
          pbVar45 = pbVar26;
          do {
            bVar13 = *pbVar47;
            if (bVar13 == *pbVar45) {
              if (bVar13 == 0) goto LAB_010dfd34;
            }
            else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar45])
            goto LAB_010dfd20;
            pbVar47 = pbVar47 + 1;
            pbVar45 = pbVar45 + 1;
          } while( true );
        }
        puVar33 = findElementWithHash_nullElement;
        goto LAB_010dfd34;
      }
    }
    else {
      local_198 = sqlite3TriggersExist(param_1,param_2,0x7f,0,0);
      if (local_198 != 0) goto LAB_010dfde4;
      if (((*(byte *)(*param_1 + 0x31) >> 6 & 1) != 0) && (*(char *)((long)param_2 + 0x3f) == '\0'))
      {
        lVar55 = param_2[0xc];
        pbVar26 = (byte *)*param_2;
        puVar36 = (uint *)(lVar55 + 0x50);
        if (*(long *)(lVar55 + 0x60) == 0) {
          puVar38 = (uint *)(lVar55 + 0x54);
        }
        else {
          bVar13 = *pbVar26;
          if (bVar13 == 0) {
            uVar23 = 0;
          }
          else {
            uVar23 = 0;
            pbVar47 = pbVar26;
            do {
              pbVar47 = pbVar47 + 1;
              uVar42 = (ulong)bVar13;
              bVar13 = *pbVar47;
              uVar23 = (uVar23 + (byte)sqlite3UpperToLower[uVar42]) * -0x61c8864f;
            } while (bVar13 != 0);
          }
          uVar24 = *puVar36;
          uVar25 = 0;
          if (uVar24 != 0) {
            uVar25 = uVar23 / uVar24;
          }
          puVar36 = (uint *)(*(long *)(lVar55 + 0x60) + (ulong)(uVar23 - uVar25 * uVar24) * 0x10);
          puVar38 = puVar36;
        }
        uVar23 = *puVar38;
        if (uVar23 != 0) {
          puVar33 = (undefined1 *)(puVar36 + 2);
LAB_010dfd78:
          puVar33 = *(undefined1 **)puVar33;
          uVar23 = uVar23 - 1;
          pbVar47 = *(byte **)((long)puVar33 + 0x18);
          pbVar45 = pbVar26;
          do {
            bVar13 = *pbVar47;
            if (bVar13 == *pbVar45) {
              if (bVar13 == 0) goto LAB_010dfdd0;
            }
            else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar45])
            goto LAB_010dfdbc;
            pbVar47 = pbVar47 + 1;
            pbVar45 = pbVar45 + 1;
          } while( true );
        }
        puVar33 = findElementWithHash_nullElement;
        goto LAB_010dfdd0;
      }
    }
  }
LAB_010dfb60:
  local_198 = 0;
  local_188 = 0;
  iVar56 = 0;
  goto LAB_010dfe50;
LAB_010dfd20:
  if (uVar23 == 0) goto code_r0x010dfd24;
  goto LAB_010dfcdc;
code_r0x010dfd24:
  puVar33 = findElementWithHash_nullElement;
LAB_010dfd34:
  if (*(long *)((long)puVar33 + 0x10) == 0) goto LAB_010dfdd8;
LAB_010dfd3c:
  local_198 = 0;
  goto LAB_010dfde4;
LAB_010dfdbc:
  if (uVar23 == 0) goto code_r0x010dfdc0;
  goto LAB_010dfd78;
LAB_010e1710:
  if (uVar25 == 0) goto LAB_010e1714;
  goto LAB_010e16cc;
code_r0x010dfdc0:
  puVar33 = findElementWithHash_nullElement;
LAB_010dfdd0:
  if (*(long *)((long)puVar33 + 0x10) != 0) goto LAB_010dfd3c;
LAB_010dfdd8:
  local_198 = 0;
  if (param_2[9] == 0) goto LAB_010dfb60;
LAB_010dfde4:
  iVar56 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar56;
  iVar21 = (int)plVar54[0x13];
  if (iVar21 < *(int *)((long)plVar54 + 0x9c)) {
    puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar21 * 0x18);
    *(int *)(plVar54 + 0x13) = iVar21 + 1;
    *puVar31 = 0x46;
    *(int *)(puVar31 + 1) = iVar56;
    *(undefined4 *)((long)puVar31 + 0xc) = 0;
    puVar31[2] = 0;
  }
  else {
    growOp3(plVar54,0x46,0,iVar56,0);
  }
  local_188 = *(int *)((long)param_1 + 0x44) - 1;
  *(uint *)((long)param_1 + 0x44) = local_188;
LAB_010dfe50:
  plVar37 = (long *)0x0;
  local_18c = 0;
  iVar21 = 0;
  if (param_8 == '\0') {
    local_184 = 0;
    local_180 = 0;
    local_138 = 0;
    iVar20 = 0;
    goto LAB_010e0380;
  }
  local_184 = 0;
  local_180 = 0;
  local_138 = 0;
  iVar20 = 0;
  if (local_e0 != 0) goto LAB_010e0380;
  iVar21 = *(int *)((long)param_1 + 0x44);
  iVar20 = iVar21 + -1;
  *(int *)((long)param_1 + 0x44) = iVar20;
  uVar23 = local_d4;
  if (local_d4 == 0xb) {
    uVar23 = 2;
    if (*(byte *)((long)param_2 + 0x3e) != 0xb) {
      uVar23 = (uint)*(byte *)((long)param_2 + 0x3e);
    }
  }
  if (param_13 == (long *)0x0) {
    local_138 = 0;
    plVar37 = (long *)0x0;
  }
  else {
    plVar37 = param_13;
    do {
      if ((*plVar37 == 0) || (plVar37[7] == 0)) {
        uVar23 = 4;
        if ((char)plVar37[5] != '\0') {
          uVar23 = 6;
        }
        if (plVar37 != param_13) goto LAB_010dfed8;
        goto LAB_010dff40;
      }
      plVar37 = (long *)plVar37[4];
    } while (plVar37 != (long *)0x0);
    if (param_13 == (long *)0x0) {
LAB_010dff40:
      local_138 = 0;
    }
    else {
LAB_010dfed8:
      local_138 = (int)plVar54[0x13];
      if (local_138 < *(int *)((long)plVar54 + 0x9c)) {
        puVar33 = (undefined1 *)(plVar54[0x12] + (long)local_138 * 0x18);
        *(int *)(plVar54 + 0x13) = local_138 + 1;
        *puVar33 = 0xb;
        *(undefined8 *)(puVar33 + 9) = 0;
        *(undefined8 *)(puVar33 + 1) = 0;
        *(undefined8 *)(puVar33 + 0x10) = 0;
      }
      else {
        local_138 = growOp3(plVar54,0xb,0,0,0);
      }
    }
  }
  local_180 = 0;
  if ((uVar23 == 5) && (local_d4 != 5)) {
    if (param_2[2] == 0) {
      local_180 = 0;
    }
    else {
      local_180 = (int)plVar54[0x13];
      if (local_180 < *(int *)((long)plVar54 + 0x9c)) {
        puVar33 = (undefined1 *)(plVar54[0x12] + (long)local_180 * 0x18);
        local_180 = local_180 + 1;
        *(int *)(plVar54 + 0x13) = local_180;
        *puVar33 = 0xb;
        *(undefined8 *)(puVar33 + 9) = 0;
        *(undefined8 *)(puVar33 + 1) = 0;
        *(undefined8 *)(puVar33 + 0x10) = 0;
      }
      else {
        local_180 = growOp3(plVar54,0xb,0,0,0);
        local_180 = local_180 + 1;
      }
    }
  }
  uVar24 = *(uint *)(plVar54 + 0x13);
  if (param_7 != 0) {
    if ((int)uVar24 < *(int *)((long)plVar54 + 0x9c)) {
      puVar34 = (undefined4 *)(plVar54[0x12] + (long)(int)uVar24 * 0x18);
      *(uint *)(plVar54 + 0x13) = uVar24 + 1;
      *puVar34 = 0x35;
      puVar34[1] = param_6;
      puVar34[2] = iVar20;
      puVar34[3] = param_7;
      *(undefined8 *)(puVar34 + 4) = 0;
    }
    else {
      growOp3(plVar54,0x35,param_6,iVar21 + -1,param_7);
    }
    uVar24 = *(uint *)(plVar54 + 0x13);
    if (0 < (int)uVar24) {
      *(undefined2 *)(plVar54[0x12] + (ulong)uVar24 * 0x18 + -0x16) = 0x90;
    }
  }
  if ((int)uVar24 < *(int *)((long)plVar54 + 0x9c)) {
    puVar34 = (undefined4 *)(plVar54[0x12] + (long)(int)uVar24 * 0x18);
    *(uint *)(plVar54 + 0x13) = uVar24 + 1;
    *puVar34 = 0x21;
    puVar34[1] = param_4;
    puVar34[2] = iVar20;
    puVar34[3] = param_6;
    *(undefined8 *)(puVar34 + 4) = 0;
  }
  else {
    growOp3(plVar54,0x21,param_4,iVar21 + -1,param_6);
  }
  if (uVar23 < 4) {
    if (2 < uVar23 - 1) {
LAB_010e0174:
      uVar23 = 2;
    }
    sqlite3RowidConstraint(param_1,uVar23,param_2);
LAB_010e0190:
    local_184 = 0;
    local_18c = 0;
  }
  else {
    if (uVar23 == 4) {
LAB_010e0114:
      iVar20 = (int)plVar54[0x13];
      if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
        puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar20 * 0x18);
        *(int *)(plVar54 + 0x13) = iVar20 + 1;
        *puVar31 = 0xb;
        *(undefined4 *)(puVar31 + 1) = param_10;
        *(undefined4 *)((long)puVar31 + 0xc) = 0;
        puVar31[2] = 0;
      }
      else {
        growOp3(plVar54,0xb,0,param_10,0);
      }
      goto LAB_010e0190;
    }
    if (uVar23 != 5) {
      if (uVar23 != 6) goto LAB_010e0174;
      sqlite3UpsertDoUpdate(param_1,param_13,param_2,0,param_4);
      goto LAB_010e0114;
    }
    if (iVar56 == 0) {
      local_184 = 1;
      if (param_2[2] == 0) {
        local_18c = 0;
      }
      else {
        plVar27 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar27 = (long *)param_1[0x14];
        }
        *(undefined1 *)(plVar27 + 4) = 1;
        sqlite3GenerateRowIndexDelete(param_1,param_2,param_4,param_5,0,0xffffffff);
        local_18c = 0;
      }
    }
    else {
      plVar27 = param_1;
      if ((long *)param_1[0x14] != (long *)0x0) {
        plVar27 = (long *)param_1[0x14];
      }
      *(undefined1 *)(plVar27 + 4) = 1;
      sqlite3GenerateRowDelete(param_1,param_2,local_198,param_4,param_5,param_6,1,0,5,1,0xffffffff)
      ;
      iVar20 = (int)plVar54[0x13];
      if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
        puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar20 * 0x18);
        *(int *)(plVar54 + 0x13) = iVar20 + 1;
        *puVar34 = 0x54;
        puVar34[1] = iVar56;
        *(undefined8 *)(puVar34 + 2) = 1;
        *(undefined8 *)(puVar34 + 4) = 0;
      }
      else {
        growOp3(plVar54,0x54,iVar56,1,0);
      }
      local_18c = 1;
      local_184 = 1;
    }
  }
  lVar55 = plVar54[3];
  if (*(int *)(lVar55 + 0x44) + *(int *)(lVar55 + 0x48) < 0) {
    resizeResolveLabel(lVar55,plVar54);
  }
  else {
    *(int *)(*(long *)(lVar55 + 0x50) + (long)-iVar21 * 4) = (int)plVar54[0x13];
  }
  if ((param_13 == (long *)0x0) || (plVar37 == param_13)) {
    if (local_180 == 0) {
      iVar21 = 0;
      local_180 = 0;
      iVar20 = 0;
    }
    else {
      iVar21 = (int)plVar54[0x13];
      if (iVar21 < *(int *)((long)plVar54 + 0x9c)) {
        puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar21 * 0x18);
        *(int *)(plVar54 + 0x13) = iVar21 + 1;
        *puVar33 = 0xb;
        *(undefined8 *)(puVar33 + 9) = 0;
        *(undefined8 *)(puVar33 + 1) = 0;
        *(undefined8 *)(puVar33 + 0x10) = 0;
      }
      else {
        iVar21 = growOp3(plVar54,0xb,0,0,0);
      }
      if (*(char *)(*plVar54 + 99) == '\0') {
        iVar20 = (int)plVar54[0x13];
        if (0 < local_180) {
          iVar20 = local_180;
        }
        puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar20 * 0x18 + -0x18);
      }
      else {
        puVar33 = &sqlite3VdbeGetOp_dummy;
      }
      iVar20 = 0;
      *(int *)(puVar33 + 8) = (int)plVar54[0x13];
    }
  }
  else {
    iVar20 = (int)plVar54[0x13];
    if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
      puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar20 * 0x18);
      iVar21 = 0;
      *(int *)(plVar54 + 0x13) = iVar20 + 1;
      *puVar33 = 0xb;
      *(undefined8 *)(puVar33 + 9) = 0;
      *(undefined8 *)(puVar33 + 1) = 0;
      *(undefined8 *)(puVar33 + 0x10) = 0;
    }
    else {
      iVar20 = growOp3(plVar54,0xb,0,0,0);
      iVar21 = 0;
    }
  }
LAB_010e0380:
  if (bVar18) {
    iVar50 = 0;
    lVar55 = local_b0;
  }
  else {
    iVar50 = *(int *)(dest + 8);
    lVar55 = *(long *)dest;
  }
  if (lVar55 == 0) {
    local_15c = local_188;
  }
  else {
    local_e8 = 0;
    local_15c = local_188;
LAB_010e0440:
    do {
      lVar58 = (long)iVar50;
      if (*(int *)(param_3 + (long)iVar50 * 4) != 0) {
        if (param_13 != (long *)0x0) {
          plVar37 = param_13;
          do {
            if ((*plVar37 == 0) || (plVar37[7] == lVar55)) break;
            plVar37 = (long *)plVar37[4];
          } while (plVar37 != (long *)0x0);
          if ((local_138 != 0) && (plVar37 == param_13)) {
            puVar33 = &sqlite3VdbeGetOp_dummy;
            if (*(char *)(*plVar54 + 99) == '\0') {
              iVar10 = (int)plVar54[0x13] + -1;
              if (-1 < local_138) {
                iVar10 = local_138;
              }
              puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar10 * 0x18);
            }
            *(int *)(puVar33 + 8) = (int)plVar54[0x13];
          }
        }
        iVar10 = *(int *)((long)param_1 + 0x44);
        iVar51 = iVar10 + -1;
        *(int *)((long)param_1 + 0x44) = iVar51;
        if (bVar17) {
          lVar43 = *(long *)(lVar55 + 0x48);
        }
        else {
          sqlite3TableAffinity(plVar54,param_2,param_6 + 1);
          bVar17 = true;
          lVar43 = *(long *)(lVar55 + 0x48);
        }
        if (lVar43 != 0) {
          iVar29 = (int)plVar54[0x13];
          uVar60 = *(undefined4 *)(param_3 + lVar58 * 4);
          if (iVar29 < *(int *)((long)plVar54 + 0x9c)) {
            puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar29 * 0x18);
            *(int *)(plVar54 + 0x13) = iVar29 + 1;
            *puVar31 = 0x49;
            *(undefined4 *)(puVar31 + 1) = uVar60;
            *(undefined4 *)((long)puVar31 + 0xc) = 0;
            puVar31[2] = 0;
          }
          else {
            growOp3(plVar54,0x49,0,uVar60,0);
          }
          lVar43 = *param_1;
          *(uint *)(param_1 + 8) = ~param_6;
          if (*(long *)(lVar55 + 0x48) == 0) {
            lVar39 = 0;
            cVar12 = *(char *)(lVar43 + 99);
          }
          else {
            lVar39 = exprDup(lVar43,*(long *)(lVar55 + 0x48),0,0);
            cVar12 = *(char *)(lVar43 + 99);
          }
          if (cVar12 == '\0') {
            sqlite3ExprIfFalse(param_1,lVar39,iVar10 + -1,0x10);
          }
          if (lVar39 != 0) {
            sqlite3ExprDeleteNN(lVar43,lVar39);
          }
          *(undefined4 *)(param_1 + 8) = 0;
        }
        iVar29 = *(int *)(param_3 + lVar58 * 4);
        uVar23 = iVar29 + 1;
        uVar42 = (ulong)uVar23;
        if (*(short *)(lVar55 + 0x60) == 0) {
          uVar35 = 0;
          iVar22 = iVar29;
        }
        else {
          uVar53 = 0;
          do {
            uVar75 = *(ushort *)(*(long *)(lVar55 + 8) + uVar53 * 2);
            uVar35 = (ulong)(short)uVar75;
            if (uVar75 == 0xffff) {
LAB_010e0658:
              iVar22 = (int)plVar54[0x13];
              if (iVar22 < *(int *)((long)plVar54 + 0x9c)) {
                puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar22 * 0x18);
                *(int *)(plVar54 + 0x13) = iVar22 + 1;
                *puVar34 = 0x50;
                puVar34[1] = param_6;
LAB_010e08a0:
                puVar34[2] = (int)uVar53 + uVar23;
                puVar34[3] = 0;
                *(undefined8 *)(puVar34 + 4) = 0;
              }
              else {
                uVar61 = 0x50;
                uVar24 = param_6;
LAB_010e08b8:
                growOp3(plVar54,uVar61,uVar24,uVar53 + uVar42,0);
              }
            }
            else {
              if (uVar75 != 0xfffe) {
                if (uVar75 == *(ushort *)((long)param_2 + 0x34)) goto LAB_010e0658;
                uVar77 = uVar75;
                if ((-1 < (short)uVar75) && ((*(uint *)(param_2 + 6) >> 5 & 1) != 0)) {
                  lVar43 = param_2[1];
                  if (uVar75 == 0) {
                    uVar35 = 0;
                    uVar77 = 0;
                  }
                  else {
                    if (uVar75 < 5) {
                      lVar39 = 0;
                      uVar77 = 0;
                    }
                    else {
                      if (uVar75 < 0x11) {
                        lVar39 = 0;
                        uVar77 = 0;
                      }
                      else {
                        uVar61 = 0;
                        uVar67 = 0;
                        uVar73 = 0;
                        uVar80 = 0;
                        puVar41 = (ushort *)(lVar43 + 0x8e);
                        uVar49 = 0x10;
                        if ((uVar75 & 0xf) != 0) {
                          uVar49 = uVar35 & 0xf;
                        }
                        lVar39 = uVar35 - uVar49;
                        uVar48 = uVar35;
                        do {
                          uVar48 = uVar48 - 0x10;
                          uVar77 = *puVar41;
                          puVar2 = puVar41 + 8;
                          puVar46 = puVar41 + 0x10;
                          puVar3 = puVar41 + 0x18;
                          puVar1 = puVar41 + 0x20;
                          puVar4 = puVar41 + 0x28;
                          puVar5 = puVar41 + 0x30;
                          puVar6 = puVar41 + 0x38;
                          sVar62 = (ushort)(~(byte)(puVar41[-0x40] >> 5) & 1) + (short)uVar61;
                          sVar63 = (ushort)(~((byte)puVar41[-0x38] >> 5) & 1) +
                                   (short)((ulong)uVar61 >> 0x10);
                          sVar64 = (ushort)(~((byte)puVar41[-0x30] >> 5) & 1) +
                                   (short)((ulong)uVar61 >> 0x20);
                          sVar65 = (ushort)(~(byte)(puVar41[-0x28] >> 5) & 1) +
                                   (short)((ulong)uVar61 >> 0x30);
                          uVar61 = CONCAT26(sVar65,CONCAT24(sVar64,CONCAT22(sVar63,sVar62)));
                          sVar66 = (ushort)(~(byte)(puVar41[-0x20] >> 5) & 1) + (short)uVar67;
                          sVar68 = (ushort)(~((byte)puVar41[-0x18] >> 5) & 1) +
                                   (short)((ulong)uVar67 >> 0x10);
                          sVar69 = (ushort)(~((byte)puVar41[-0x10] >> 5) & 1) +
                                   (short)((ulong)uVar67 >> 0x20);
                          sVar70 = (ushort)(~((byte)puVar41[-8] >> 5) & 1) +
                                   (short)((ulong)uVar67 >> 0x30);
                          uVar67 = CONCAT26(sVar70,CONCAT24(sVar69,CONCAT22(sVar68,sVar66)));
                          puVar41 = puVar41 + 0x80;
                          sVar71 = (ushort)(~(byte)(uVar77 >> 5) & 1) + (short)uVar73;
                          sVar74 = (ushort)(~(byte)(*puVar2 >> 5) & 1) +
                                   (short)((ulong)uVar73 >> 0x10);
                          sVar76 = (ushort)(~(byte)(*puVar46 >> 5) & 1) +
                                   (short)((ulong)uVar73 >> 0x20);
                          sVar78 = (ushort)(~(byte)(*puVar3 >> 5) & 1) +
                                   (short)((ulong)uVar73 >> 0x30);
                          uVar73 = CONCAT26(sVar78,CONCAT24(sVar76,CONCAT22(sVar74,sVar71)));
                          sVar79 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar80;
                          sVar81 = (ushort)(~(byte)(*puVar4 >> 5) & 1) +
                                   (short)((ulong)uVar80 >> 0x10);
                          sVar82 = (ushort)(~(byte)(*puVar5 >> 5) & 1) +
                                   (short)((ulong)uVar80 >> 0x20);
                          sVar84 = (ushort)(~(byte)(*puVar6 >> 5) & 1) +
                                   (short)((ulong)uVar80 >> 0x30);
                          uVar80 = CONCAT26(sVar84,CONCAT24(sVar82,CONCAT22(sVar81,sVar79)));
                        } while (uVar49 != uVar48);
                        uVar77 = sVar71 + sVar62 + sVar74 + sVar63 + sVar76 + sVar64 +
                                 sVar78 + sVar65 + sVar79 + sVar66 + sVar81 + sVar68 +
                                 sVar82 + sVar69 + sVar84 + sVar70;
                        if (uVar49 < 5) goto LAB_010e0828;
                      }
                      uVar48 = (ulong)uVar77;
                      uVar49 = 4;
                      if ((uVar75 & 3) != 0) {
                        uVar49 = uVar35 & 3;
                      }
                      lVar40 = lVar39 * 0x10;
                      lVar44 = uVar49 + lVar39;
                      lVar39 = uVar35 - uVar49;
                      lVar44 = lVar44 - uVar35;
                      puVar41 = (ushort *)(lVar43 + lVar40 + 0x2e);
                      do {
                        puVar1 = puVar41 + -0x10;
                        puVar46 = puVar41 + -8;
                        lVar44 = lVar44 + 4;
                        puVar2 = puVar41 + 8;
                        uVar77 = *puVar41;
                        puVar41 = puVar41 + 0x20;
                        uVar72 = CONCAT14(~(byte)(uVar77 >> 5),
                                          (uint)(CONCAT12(~(byte)(*puVar46 >> 5),
                                                          (ushort)(~(byte)(*puVar1 >> 5) & 1)) &
                                                0x1ffff)) & 0x1ffffffff;
                        sVar62 = (short)uVar72 + (short)uVar48;
                        sVar63 = (short)(uVar72 >> 0x10) + (short)(uVar48 >> 0x10);
                        sVar64 = (ushort)(byte)(uVar72 >> 0x20) + (short)(uVar48 >> 0x20);
                        sVar65 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar48 >> 0x30);
                        uVar48 = CONCAT26(sVar65,CONCAT24(sVar64,CONCAT22(sVar63,sVar62)));
                      } while (lVar44 != 0);
                      uVar77 = sVar62 + sVar63 + sVar64 + sVar65;
                    }
LAB_010e0828:
                    lVar40 = uVar35 - lVar39;
                    puVar41 = (ushort *)(lVar43 + lVar39 * 0x10 + 0xe);
                    do {
                      lVar40 = lVar40 + -1;
                      uVar77 = ((*puVar41 >> 5 ^ 0xffff) & 1) + uVar77;
                      puVar41 = puVar41 + 8;
                    } while (lVar40 != 0);
                  }
                  if ((*(ushort *)(lVar43 + uVar35 * 0x10 + 0xe) >> 5 & 1) != 0) {
                    uVar77 = (uVar75 - uVar77) + *(short *)(param_2 + 7);
                  }
                }
                iVar22 = (int)plVar54[0x13];
                uVar24 = param_6 + 1 + (int)(short)uVar77;
                if (*(int *)((long)plVar54 + 0x9c) <= iVar22) {
                  uVar61 = 0x4f;
                  goto LAB_010e08b8;
                }
                puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar22 * 0x18);
                *(int *)(plVar54 + 0x13) = iVar22 + 1;
                *puVar34 = 0x4f;
                puVar34[1] = uVar24;
                goto LAB_010e08a0;
              }
              *(uint *)(param_1 + 8) = ~param_6;
              sqlite3ExprCodeCopy(param_1,*(undefined8 *)
                                           (*(long *)(lVar55 + 0x50) + uVar53 * 0x18 + 8),
                                  uVar23 + (int)uVar53);
              *(undefined4 *)(param_1 + 8) = 0;
            }
            uVar35 = (ulong)*(ushort *)(lVar55 + 0x60);
            uVar53 = uVar53 + 1;
          } while (uVar53 < uVar35);
          iVar22 = *(int *)(param_3 + lVar58 * 4);
        }
        iVar7 = (int)plVar54[0x13];
        if (iVar7 < *(int *)((long)plVar54 + 0x9c)) {
          puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar7 * 0x18);
          *(int *)(plVar54 + 0x13) = iVar7 + 1;
          *puVar34 = 0x5f;
          puVar34[1] = uVar23;
          puVar34[2] = (int)uVar35;
          puVar34[3] = iVar22;
          *(undefined8 *)(puVar34 + 4) = 0;
        }
        else {
          growOp3(plVar54,0x5f,uVar42);
        }
        if ((local_e0 == lVar55 && (param_7 != 0 && param_8 == '\0')) ||
           (bVar13 = *(byte *)(lVar55 + 0x62), bVar13 == 0)) {
LAB_010e0adc:
          lVar55 = plVar54[3];
          if (*(int *)(lVar55 + 0x44) + *(int *)(lVar55 + 0x48) < 0) {
            resizeResolveLabel(lVar55,plVar54);
          }
          else {
            *(int *)(*(long *)(lVar55 + 0x50) + (long)-iVar10 * 4) = (int)plVar54[0x13];
          }
        }
        else {
          uVar24 = 2;
          if (bVar13 != 0xb) {
            uVar24 = (uint)bVar13;
          }
          if (local_d4 != 0xb) {
            uVar24 = local_d4;
          }
          if ((plVar37 != (long *)0x0) && (uVar24 = 4, (char)plVar37[5] != '\0')) {
            uVar24 = 6;
          }
          if ((((iVar50 == 0) && (*(long *)(lVar55 + 0x28) == 0)) && (local_e0 == lVar55)) &&
             (uVar24 == 5)) {
            uVar25 = (uint)*(undefined8 *)(lVar30 + 0x30);
            if ((uVar25 >> 0xd & 1) != 0) {
              lVar58 = sqlite3TriggersExist(param_1,param_2,0x7f,0,0);
              if (lVar58 != 0) goto LAB_010e0988;
              uVar25 = (uint)*(undefined8 *)(lVar30 + 0x30);
            }
            if ((uVar25 >> 0xe & 1) == 0) goto LAB_010e0adc;
            if (param_2[9] == 0) {
              lVar58 = param_2[0xc];
              pbVar26 = (byte *)*param_2;
              puVar36 = (uint *)(lVar58 + 0x50);
              if (*(long *)(lVar58 + 0x60) == 0) {
                puVar38 = (uint *)(lVar58 + 0x54);
              }
              else {
                bVar13 = *pbVar26;
                if (bVar13 == 0) {
                  uVar25 = 0;
                }
                else {
                  uVar25 = 0;
                  pbVar47 = pbVar26;
                  do {
                    pbVar47 = pbVar47 + 1;
                    uVar35 = (ulong)bVar13;
                    bVar13 = *pbVar47;
                    uVar25 = (uVar25 + (byte)sqlite3UpperToLower[uVar35]) * -0x61c8864f;
                  } while (bVar13 != 0);
                }
                uVar11 = *puVar36;
                uVar16 = 0;
                if (uVar11 != 0) {
                  uVar16 = uVar25 / uVar11;
                }
                puVar36 = (uint *)(*(long *)(lVar58 + 0x60) +
                                  (ulong)(uVar25 - uVar16 * uVar11) * 0x10);
                puVar38 = puVar36;
              }
              uVar25 = *puVar38;
              if (uVar25 != 0) {
                puVar33 = (undefined1 *)(puVar36 + 2);
LAB_010e16cc:
                puVar33 = *(undefined1 **)puVar33;
                uVar25 = uVar25 - 1;
                pbVar47 = *(byte **)((long)puVar33 + 0x18);
                pbVar45 = pbVar26;
                do {
                  bVar13 = *pbVar47;
                  if (bVar13 == *pbVar45) {
                    if (bVar13 == 0) goto LAB_010e171c;
                  }
                  else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar45])
                  goto LAB_010e1710;
                  pbVar47 = pbVar47 + 1;
                  pbVar45 = pbVar45 + 1;
                } while( true );
              }
LAB_010e1714:
              puVar33 = findElementWithHash_nullElement;
LAB_010e171c:
              if (*(long *)((long)puVar33 + 0x10) == 0) goto LAB_010e0adc;
            }
          }
LAB_010e0988:
          iVar22 = (int)plVar54[0x13];
          uVar75 = *(ushort *)(lVar55 + 0x5e);
          iVar7 = iVar50 + param_5;
          if (iVar22 < *(int *)((long)plVar54 + 0x9c)) {
            puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar22 * 0x18);
            *(int *)(plVar54 + 0x13) = iVar22 + 1;
            *puVar34 = 0x1d;
            puVar34[1] = iVar7;
            *(undefined8 *)(puVar34 + 4) = 0;
            puVar34[2] = iVar51;
            puVar34[3] = uVar23;
          }
          else {
            iVar22 = growOp3(plVar54,0x1d,iVar7,iVar10 + -1,uVar42);
          }
          if (*(char *)(*plVar54 + 99) == '\0') {
            lVar58 = plVar54[0x12] + (long)iVar22 * 0x18;
            *(undefined1 *)(lVar58 + 1) = 0xfd;
            *(uint *)(lVar58 + 0x10) = (uint)uVar75;
          }
          uVar25 = iVar29 + 1;
          if (local_e0 != lVar55) {
            if (uVar28 == 1) {
              if (*(char *)((long)param_1 + 0x1f) == '\0') {
                uVar25 = (int)param_1[7] + 1;
                *(uint *)(param_1 + 7) = uVar25;
              }
              else {
                bVar13 = *(char *)((long)param_1 + 0x1f) - 1;
                *(byte *)((long)param_1 + 0x1f) = bVar13;
                uVar25 = *(uint *)((long)param_1 + (ulong)bVar13 * 4 + 200);
              }
            }
            else if ((int)param_1[5] < (int)uVar28) {
              uVar25 = (int)param_1[7] + 1;
              *(uint *)(param_1 + 7) = (int)param_1[7] + uVar28;
            }
            else {
              uVar25 = *(uint *)((long)param_1 + 0x2c);
              *(uint *)(param_1 + 5) = (int)param_1[5] - uVar28;
              *(uint *)((long)param_1 + 0x2c) = uVar25 + uVar28;
            }
          }
          if ((param_7 != 0) || (uVar24 == 5)) {
            if (*(char *)(param_2 + 6) < '\0') {
              if ((local_e0 != lVar55) && (*(short *)(local_e0 + 0x5e) != 0)) {
                uVar42 = 0;
                do {
                  if ((ulong)*(ushort *)(lVar55 + 0x60) != 0) {
                    uVar35 = 0;
                    do {
                      if (*(short *)(*(long *)(local_e0 + 8) + uVar42 * 2) ==
                          *(short *)(*(long *)(lVar55 + 8) + uVar35 * 2)) {
                        iVar57 = (int)(short)uVar35;
                        goto LAB_010e0d00;
                      }
                      uVar35 = uVar35 + 1;
                    } while (*(ushort *)(lVar55 + 0x60) != uVar35);
                  }
                  iVar57 = -1;
LAB_010e0d00:
                  iVar8 = (int)plVar54[0x13];
                  if (iVar8 < *(int *)((long)plVar54 + 0x9c)) {
                    puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar8 * 0x18);
                    *(int *)(plVar54 + 0x13) = iVar8 + 1;
                    *puVar34 = 0x5c;
                    puVar34[3] = (int)uVar42 + uVar25;
                    puVar34[1] = iVar7;
                    puVar34[2] = iVar57;
                    *(undefined8 *)(puVar34 + 4) = 0;
                  }
                  else {
                    growOp3(plVar54,0x5c,iVar7,iVar57,uVar42 + uVar25);
                  }
                  uVar42 = uVar42 + 1;
                } while (uVar42 < *(ushort *)(local_e0 + 0x5e));
              }
              if ((param_7 != 0) && (*(ushort *)(local_e0 + 0x5e) != 0)) {
                uVar42 = 0;
                uVar11 = uVar23;
                if ((*(ushort *)(lVar55 + 99) & 3) != 2) {
                  uVar11 = uVar25;
                }
                iVar57 = (int)plVar54[0x13] + (uint)*(ushort *)(local_e0 + 0x5e);
                uVar60 = 0x34;
                do {
                  lVar58 = *param_1;
                  uVar14 = *(undefined1 *)(lVar58 + 0x60);
                  cVar12 = *(char *)(lVar58 + 0xc5);
                  uVar61 = *(undefined8 *)(*(long *)(local_e0 + 0x40) + uVar42 * 8);
                  lVar58 = sqlite3FindCollSeq(lVar58,uVar14,uVar61,cVar12);
                  if ((cVar12 == '\0') && ((lVar58 == 0 || (*(long *)(lVar58 + 0x18) == 0)))) {
                    lVar58 = sqlite3GetCollSeq(param_1,uVar14,lVar58,uVar61);
                  }
                  uVar75 = *(ushort *)(*(long *)(local_e0 + 8) + uVar42 * 2);
                  uVar35 = (ulong)(short)uVar75;
                  bVar19 = uVar42 != *(ushort *)(local_e0 + 0x5e) - 1;
                  iVar8 = iVar51;
                  if (bVar19) {
                    iVar8 = iVar57;
                  }
                  uVar9 = 0x35;
                  if (bVar19) {
                    uVar9 = uVar60;
                  }
                  uVar77 = uVar75;
                  if ((-1 < (long)uVar35) && ((*(uint *)(param_2 + 6) >> 5 & 1) != 0)) {
                    lVar43 = param_2[1];
                    if (uVar75 == 0) {
                      uVar35 = 0;
                      uVar77 = 0;
                    }
                    else {
                      if (uVar75 < 5) {
                        lVar39 = 0;
                        uVar77 = 0;
                      }
                      else {
                        if (uVar75 < 0x11) {
                          lVar39 = 0;
                          uVar77 = 0;
                        }
                        else {
                          uVar61 = 0;
                          uVar67 = 0;
                          uVar73 = 0;
                          uVar80 = 0;
                          puVar41 = (ushort *)(lVar43 + 0x8e);
                          uVar53 = 0x10;
                          if ((uVar75 & 0xf) != 0) {
                            uVar53 = uVar35 & 0xf;
                          }
                          lVar39 = uVar35 - uVar53;
                          uVar49 = uVar35;
                          do {
                            uVar49 = uVar49 - 0x10;
                            uVar77 = *puVar41;
                            puVar2 = puVar41 + 8;
                            puVar46 = puVar41 + 0x10;
                            puVar3 = puVar41 + 0x18;
                            puVar1 = puVar41 + 0x20;
                            puVar4 = puVar41 + 0x28;
                            puVar5 = puVar41 + 0x30;
                            puVar6 = puVar41 + 0x38;
                            sVar62 = (ushort)(~(byte)(puVar41[-0x40] >> 5) & 1) + (short)uVar61;
                            sVar63 = (ushort)(~((byte)puVar41[-0x38] >> 5) & 1) +
                                     (short)((ulong)uVar61 >> 0x10);
                            sVar64 = (ushort)(~((byte)puVar41[-0x30] >> 5) & 1) +
                                     (short)((ulong)uVar61 >> 0x20);
                            sVar65 = (ushort)(~(byte)(puVar41[-0x28] >> 5) & 1) +
                                     (short)((ulong)uVar61 >> 0x30);
                            uVar61 = CONCAT26(sVar65,CONCAT24(sVar64,CONCAT22(sVar63,sVar62)));
                            sVar66 = (ushort)(~(byte)(puVar41[-0x20] >> 5) & 1) + (short)uVar67;
                            sVar68 = (ushort)(~((byte)puVar41[-0x18] >> 5) & 1) +
                                     (short)((ulong)uVar67 >> 0x10);
                            sVar69 = (ushort)(~((byte)puVar41[-0x10] >> 5) & 1) +
                                     (short)((ulong)uVar67 >> 0x20);
                            sVar70 = (ushort)(~((byte)puVar41[-8] >> 5) & 1) +
                                     (short)((ulong)uVar67 >> 0x30);
                            uVar67 = CONCAT26(sVar70,CONCAT24(sVar69,CONCAT22(sVar68,sVar66)));
                            puVar41 = puVar41 + 0x80;
                            sVar71 = (ushort)(~(byte)(uVar77 >> 5) & 1) + (short)uVar73;
                            sVar74 = (ushort)(~(byte)(*puVar2 >> 5) & 1) +
                                     (short)((ulong)uVar73 >> 0x10);
                            sVar76 = (ushort)(~(byte)(*puVar46 >> 5) & 1) +
                                     (short)((ulong)uVar73 >> 0x20);
                            sVar78 = (ushort)(~(byte)(*puVar3 >> 5) & 1) +
                                     (short)((ulong)uVar73 >> 0x30);
                            uVar73 = CONCAT26(sVar78,CONCAT24(sVar76,CONCAT22(sVar74,sVar71)));
                            sVar79 = (ushort)(~(byte)(*puVar1 >> 5) & 1) + (short)uVar80;
                            sVar81 = (ushort)(~(byte)(*puVar4 >> 5) & 1) +
                                     (short)((ulong)uVar80 >> 0x10);
                            sVar82 = (ushort)(~(byte)(*puVar5 >> 5) & 1) +
                                     (short)((ulong)uVar80 >> 0x20);
                            sVar84 = (ushort)(~(byte)(*puVar6 >> 5) & 1) +
                                     (short)((ulong)uVar80 >> 0x30);
                            uVar80 = CONCAT26(sVar84,CONCAT24(sVar82,CONCAT22(sVar81,sVar79)));
                          } while (uVar53 != uVar49);
                          uVar77 = sVar71 + sVar62 + sVar74 + sVar63 + sVar76 + sVar64 +
                                   sVar78 + sVar65 + sVar79 + sVar66 + sVar81 + sVar68 +
                                   sVar82 + sVar69 + sVar84 + sVar70;
                          if (uVar53 < 5) goto LAB_010e0fa4;
                        }
                        uVar49 = (ulong)uVar77;
                        uVar53 = 4;
                        if ((uVar75 & 3) != 0) {
                          uVar53 = uVar35 & 3;
                        }
                        lVar40 = lVar39 * 0x10;
                        lVar44 = uVar53 + lVar39;
                        lVar39 = uVar35 - uVar53;
                        lVar44 = lVar44 - uVar35;
                        puVar41 = (ushort *)(lVar43 + lVar40 + 0x2e);
                        do {
                          puVar1 = puVar41 + -0x10;
                          puVar46 = puVar41 + -8;
                          lVar44 = lVar44 + 4;
                          puVar2 = puVar41 + 8;
                          uVar77 = *puVar41;
                          puVar41 = puVar41 + 0x20;
                          uVar72 = CONCAT14(~(byte)(uVar77 >> 5),
                                            (uint)(CONCAT12(~(byte)(*puVar46 >> 5),
                                                            (ushort)(~(byte)(*puVar1 >> 5) & 1)) &
                                                  0x1ffff)) & 0x1ffffffff;
                          sVar62 = (short)uVar72 + (short)uVar49;
                          sVar63 = (short)(uVar72 >> 0x10) + (short)(uVar49 >> 0x10);
                          sVar64 = (ushort)(byte)(uVar72 >> 0x20) + (short)(uVar49 >> 0x20);
                          sVar65 = (ushort)(~(byte)(*puVar2 >> 5) & 1) + (short)(uVar49 >> 0x30);
                          uVar49 = CONCAT26(sVar65,CONCAT24(sVar64,CONCAT22(sVar63,sVar62)));
                        } while (lVar44 != 0);
                        uVar77 = sVar62 + sVar63 + sVar64 + sVar65;
                      }
LAB_010e0fa4:
                      lVar40 = uVar35 - lVar39;
                      puVar41 = (ushort *)(lVar43 + lVar39 * 0x10 + 0xe);
                      do {
                        lVar40 = lVar40 + -1;
                        uVar77 = ((*puVar41 >> 5 ^ 0xffff) & 1) + uVar77;
                        puVar41 = puVar41 + 8;
                      } while (lVar40 != 0);
                    }
                    if ((*(ushort *)(lVar43 + uVar35 * 0x10 + 0xe) >> 5 & 1) != 0) {
                      uVar77 = (uVar75 - uVar77) + *(short *)(param_2 + 7);
                    }
                  }
                  sqlite3VdbeAddOp4(plVar54,uVar9,param_7 + 1 + (int)(short)uVar77,iVar8,
                                    uVar11 + (int)uVar42,lVar58,0xfffffffe);
                  if (0 < (int)*(uint *)(plVar54 + 0x13)) {
                    *(undefined2 *)(plVar54[0x12] + (ulong)*(uint *)(plVar54 + 0x13) * 0x18 + -0x16)
                         = 0x90;
                  }
                  uVar42 = uVar42 + 1;
                  iVar57 = iVar8;
                  uVar60 = uVar9;
                } while (uVar42 < *(ushort *)(local_e0 + 0x5e));
              }
            }
            else {
              iVar57 = (int)plVar54[0x13];
              if (iVar57 < *(int *)((long)plVar54 + 0x9c)) {
                puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar57 * 0x18);
                *(int *)(plVar54 + 0x13) = iVar57 + 1;
                *puVar34 = 0x8c;
                puVar34[1] = iVar7;
                *(undefined8 *)(puVar34 + 4) = 0;
                puVar34[2] = uVar25;
                puVar34[3] = 0;
              }
              else {
                growOp3(plVar54,0x8c,iVar7,uVar25,0);
              }
              if (param_7 != 0) {
                iVar57 = (int)plVar54[0x13];
                if (iVar57 < *(int *)((long)plVar54 + 0x9c)) {
                  puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar57 * 0x18);
                  *(int *)(plVar54 + 0x13) = iVar57 + 1;
                  *puVar34 = 0x35;
                  puVar34[1] = uVar25;
                  *(undefined8 *)(puVar34 + 4) = 0;
                  puVar34[2] = iVar51;
                  puVar34[3] = param_7;
                }
                else {
                  growOp3(plVar54,0x35,uVar25,iVar10 + -1,param_7);
                }
                if (0 < (int)*(uint *)(plVar54 + 0x13)) {
                  *(undefined2 *)(plVar54[0x12] + (ulong)*(uint *)(plVar54 + 0x13) * 0x18 + -0x16) =
                       0x90;
                }
              }
            }
          }
          if (uVar24 - 1 < 3) {
            sqlite3UniqueConstraint(param_1,uVar24,lVar55);
          }
          else {
            if (uVar24 != 4) {
              if (uVar24 != 6) {
                iVar51 = (int)plVar54[0x13];
                if (iVar56 != 0) {
                  plVar27 = param_1;
                  if ((long *)param_1[0x14] != (long *)0x0) {
                    plVar27 = (long *)param_1[0x14];
                  }
                  *(undefined1 *)(plVar27 + 4) = 1;
                  local_18c = local_18c + 1;
                }
                if (local_198 == 0 || param_7 == 0) {
                  sqlite3GenerateRowDelete
                            (param_1,param_2,local_198,param_4,param_5,uVar25,uVar28,0,5,
                             local_e0 == lVar55,iVar7);
                }
                else {
                  if (iVar51 < *(int *)((long)plVar54 + 0x9c)) {
                    puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar51 * 0x18);
                    *(int *)(plVar54 + 0x13) = iVar51 + 1;
                    *puVar34 = 0xa5;
                    puVar34[1] = param_4;
                    *(undefined8 *)(puVar34 + 2) = 0;
                    *(undefined8 *)(puVar34 + 4) = 0;
                  }
                  else {
                    growOp3(plVar54,0xa5,param_4,0,0);
                  }
                  sqlite3GenerateRowDelete
                            (param_1,param_2,local_198,param_4,param_5,uVar25,uVar28,0,5,
                             local_e0 == lVar55,iVar7);
                  iVar7 = (int)plVar54[0x13];
                  if (iVar7 < *(int *)((long)plVar54 + 0x9c)) {
                    puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar7 * 0x18);
                    *(int *)(plVar54 + 0x13) = iVar7 + 1;
                    *puVar34 = 0xa6;
                    puVar34[1] = param_4;
                    *(undefined8 *)(puVar34 + 2) = 0;
                    *(undefined8 *)(puVar34 + 4) = 0;
                  }
                  else {
                    growOp3(plVar54,0xa6,param_4,0,0);
                  }
                }
                if (iVar56 != 0) {
                  iVar7 = (int)plVar54[0x13];
                  if (iVar7 < *(int *)((long)plVar54 + 0x9c)) {
                    puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar7 * 0x18);
                    *(int *)(plVar54 + 0x13) = iVar7 + 1;
                    *puVar34 = 0x54;
                    puVar34[1] = iVar56;
                    *(undefined8 *)(puVar34 + 2) = 1;
                    *(undefined8 *)(puVar34 + 4) = 0;
                  }
                  else {
                    growOp3(plVar54,0x54,iVar56,1,0);
                  }
                  local_110 = (int)plVar54[0x13];
                  if (local_110 < *(int *)((long)plVar54 + 0x9c)) {
                    puVar33 = (undefined1 *)(plVar54[0x12] + (long)local_110 * 0x18);
                    *(int *)(plVar54 + 0x13) = local_110 + 1;
                    *puVar33 = 0xb;
                    *(undefined8 *)(puVar33 + 9) = 0;
                    *(undefined8 *)(puVar33 + 1) = 0;
                    *(undefined8 *)(puVar33 + 0x10) = 0;
                  }
                  else {
                    local_110 = growOp3(plVar54,0xb,0,0,0);
                  }
                  lVar58 = plVar54[3];
                  if (*(int *)(lVar58 + 0x44) + *(int *)(lVar58 + 0x48) < 0) {
                    resizeResolveLabel(lVar58,plVar54);
                  }
                  else {
                    *(int *)(*(long *)(lVar58 + 0x50) + (long)(int)~local_15c * 4) =
                         (int)plVar54[0x13];
                  }
                  local_15c = *(int *)((long)param_1 + 0x44) - 1;
                  *(uint *)((long)param_1 + 0x44) = local_15c;
                  if (*(long *)(lVar55 + 0x48) != 0) {
                    iVar7 = (int)plVar54[0x13];
                    if (iVar7 < *(int *)((long)plVar54 + 0x9c)) {
                      puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar7 * 0x18);
                      *(int *)(plVar54 + 0x13) = iVar7 + 1;
                      *puVar34 = 0x32;
                      puVar34[1] = iVar29;
                      *(undefined8 *)(puVar34 + 4) = 0;
                      puVar34[2] = local_15c;
                      puVar34[3] = 0;
                    }
                    else {
                      growOp3(plVar54,0x32,iVar29,local_15c,0);
                    }
                  }
                  if (0 < iVar51 - iVar22) {
                    iVar51 = (iVar51 - iVar22) + 1;
                    do {
                      iVar29 = iVar22;
                      if (iVar22 < 0) {
                        iVar29 = (int)plVar54[0x13] + -1;
                      }
                      pbVar26 = &sqlite3VdbeGetOp_dummy;
                      if (*(char *)(*plVar54 + 99) == '\0') {
                        pbVar26 = (byte *)(plVar54[0x12] + (long)iVar29 * 0x18);
                      }
                      bVar13 = *pbVar26;
                      if (bVar13 != 0x8c) {
                        uVar15 = *(undefined2 *)(pbVar26 + 2);
                        uVar24 = *(uint *)(pbVar26 + 8);
                        if ((sqlite3OpcodeProperty[(uint)bVar13] & 1) != 0) {
                          uVar24 = local_15c;
                        }
                        lVar58 = (long)(int)*(long *)(pbVar26 + 0x10);
                        if (pbVar26[1] != 0xfd) {
                          lVar58 = *(long *)(pbVar26 + 0x10);
                        }
                        sqlite3VdbeAddOp4(plVar54,bVar13,*(undefined4 *)(pbVar26 + 4),uVar24,
                                          *(undefined4 *)(pbVar26 + 0xc),lVar58);
                        if (0 < (int)*(uint *)(plVar54 + 0x13)) {
                          *(undefined2 *)
                           (plVar54[0x12] + (ulong)*(uint *)(plVar54 + 0x13) * 0x18 + -0x16) =
                               uVar15;
                        }
                      }
                      iVar51 = iVar51 + -1;
                      iVar22 = iVar22 + 1;
                    } while (1 < iVar51);
                  }
                  sqlite3UniqueConstraint(param_1,2,lVar55);
                  puVar33 = &sqlite3VdbeGetOp_dummy;
                  if (*(char *)(*plVar54 + 99) == '\0') {
                    iVar51 = (int)plVar54[0x13] + -1;
                    if (-1 < local_110) {
                      iVar51 = local_110;
                    }
                    puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar51 * 0x18);
                  }
                  *(int *)(puVar33 + 8) = (int)plVar54[0x13];
                }
                local_184 = 1;
                goto LAB_010e1520;
              }
              sqlite3UpsertDoUpdate(param_1,param_13,param_2,lVar55);
            }
            iVar51 = (int)plVar54[0x13];
            if (iVar51 < *(int *)((long)plVar54 + 0x9c)) {
              puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar51 * 0x18);
              *(int *)(plVar54 + 0x13) = iVar51 + 1;
              *puVar31 = 0xb;
              puVar31[2] = 0;
              *(undefined4 *)(puVar31 + 1) = param_10;
              *(undefined4 *)((long)puVar31 + 0xc) = 0;
            }
            else {
              growOp3(plVar54,0xb,0,param_10,0);
            }
          }
LAB_010e1520:
          lVar55 = plVar54[3];
          if (*(int *)(lVar55 + 0x44) + *(int *)(lVar55 + 0x48) < 0) {
            resizeResolveLabel(lVar55,plVar54);
          }
          else {
            *(int *)(*(long *)(lVar55 + 0x50) + (long)-iVar10 * 4) = (int)plVar54[0x13];
          }
          if (uVar25 != uVar23) {
            if (uVar28 == 1) {
              if ((uVar25 != 0) && (bVar13 = *(byte *)((long)param_1 + 0x1f), bVar13 < 8)) {
                *(byte *)((long)param_1 + 0x1f) = bVar13 + 1;
                *(uint *)((long)param_1 + (ulong)bVar13 * 4 + 200) = uVar25;
              }
            }
            else if ((int)param_1[5] < (int)uVar28) {
              *(uint *)(param_1 + 5) = uVar28;
              *(uint *)((long)param_1 + 0x2c) = uVar25;
            }
          }
          if (((plVar37 != (long *)0x0) && (iVar20 != 0)) &&
             ((plVar27 = (long *)plVar37[4], plVar27 == (long *)0x0 ||
              ((*plVar27 == 0 || (plVar27[7] == 0)))))) {
            iVar10 = (int)plVar54[0x13];
            if (iVar10 < *(int *)((long)plVar54 + 0x9c)) {
              puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar10 * 0x18);
              *(int *)(plVar54 + 0x13) = iVar10 + 1;
              *puVar31 = 0xb;
              puVar31[2] = 0;
              *(int *)(puVar31 + 1) = local_138 + 1;
              *(undefined4 *)((long)puVar31 + 0xc) = 0;
            }
            else {
              growOp3(plVar54,0xb,0,local_138 + 1,0);
            }
            puVar33 = &sqlite3VdbeGetOp_dummy;
            if (*(char *)(*plVar54 + 99) == '\0') {
              iVar10 = (int)plVar54[0x13] + -1;
              if (-1 < iVar20) {
                iVar10 = iVar20;
              }
              puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar10 * 0x18);
            }
            iVar20 = 0;
            *(int *)(puVar33 + 8) = (int)plVar54[0x13];
          }
        }
      }
      if (bVar18) {
        lVar55 = *(long *)(local_b0 + 0x28);
        iVar50 = iVar50 + 1;
        local_b0 = lVar55;
        if (lVar55 == 0) break;
        goto LAB_010e0440;
      }
      local_e8 = local_e8 + 1;
      bVar19 = (int)local_b0 <= local_e8;
      iVar50 = local_e8;
      if (bVar19) break;
      iVar50 = *(int *)(dest + (long)local_e8 * 0x10 + 8);
      lVar55 = *(long *)(dest + (long)local_e8 * 0x10);
    } while (lVar55 != 0);
  }
  if (local_180 != 0) {
    iVar20 = (int)plVar54[0x13];
    if (iVar20 < *(int *)((long)plVar54 + 0x9c)) {
      puVar31 = (undefined8 *)(plVar54[0x12] + (long)iVar20 * 0x18);
      *(int *)(plVar54 + 0x13) = iVar20 + 1;
      *puVar31 = 0xb;
      *(int *)(puVar31 + 1) = local_180;
      *(undefined4 *)((long)puVar31 + 0xc) = 0;
      puVar31[2] = 0;
    }
    else {
      growOp3(plVar54,0xb,0,local_180,0);
    }
    if (*(char *)(*plVar54 + 99) == '\0') {
      iVar20 = (int)plVar54[0x13] + -1;
      if (-1 < iVar21) {
        iVar20 = iVar21;
      }
      puVar33 = (undefined1 *)(plVar54[0x12] + (long)iVar20 * 0x18);
    }
    else {
      puVar33 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar33 + 8) = (int)plVar54[0x13];
  }
  if (local_18c != 0) {
    iVar21 = (int)plVar54[0x13];
    if (iVar21 < *(int *)((long)plVar54 + 0x9c)) {
      puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar21 * 0x18);
      *(int *)(plVar54 + 0x13) = iVar21 + 1;
      *puVar34 = 0x14;
      puVar34[1] = iVar56;
      puVar34[2] = local_15c;
      puVar34[3] = 0;
      *(undefined8 *)(puVar34 + 4) = 0;
    }
    else {
      growOp3(plVar54,0x14,iVar56,local_15c,0);
    }
    uVar28 = *(uint *)(plVar54 + 0x13);
    if (local_e0 == 0) {
      if (param_7 != 0) {
        if ((int)uVar28 < *(int *)((long)plVar54 + 0x9c)) {
          puVar34 = (undefined4 *)(plVar54[0x12] + (long)(int)uVar28 * 0x18);
          *(uint *)(plVar54 + 0x13) = uVar28 + 1;
          *puVar34 = 0x35;
          puVar34[1] = param_6;
          *(undefined8 *)(puVar34 + 4) = 0;
          puVar34[2] = local_188;
          puVar34[3] = param_7;
        }
        else {
          growOp3(plVar54,0x35,param_6,local_188,param_7);
        }
        uVar28 = *(uint *)(plVar54 + 0x13);
        if (0 < (int)uVar28) {
          *(undefined2 *)(plVar54[0x12] + (ulong)uVar28 * 0x18 + -0x16) = 0x90;
        }
      }
      if ((int)uVar28 < *(int *)((long)plVar54 + 0x9c)) {
        puVar34 = (undefined4 *)(plVar54[0x12] + (long)(int)uVar28 * 0x18);
        *(uint *)(plVar54 + 0x13) = uVar28 + 1;
        *puVar34 = 0x21;
        puVar34[1] = param_4;
        *(undefined8 *)(puVar34 + 4) = 0;
        puVar34[2] = local_188;
        puVar34[3] = param_6;
      }
      else {
        growOp3(plVar54,0x21,param_4,local_188,param_6);
      }
      sqlite3RowidConstraint(param_1,2,param_2);
    }
    else if ((int)uVar28 < *(int *)((long)plVar54 + 0x9c)) {
      puVar31 = (undefined8 *)(plVar54[0x12] + (long)(int)uVar28 * 0x18);
      *(uint *)(plVar54 + 0x13) = uVar28 + 1;
      *puVar31 = 0xb;
      *(uint *)(puVar31 + 1) = local_188;
      *(undefined4 *)((long)puVar31 + 0xc) = 0;
      puVar31[2] = 0;
    }
    else {
      growOp3(plVar54,0xb,0,local_188,0);
    }
    lVar30 = plVar54[3];
    if (*(int *)(lVar30 + 0x44) + *(int *)(lVar30 + 0x48) < 0) {
      resizeResolveLabel(lVar30,plVar54);
    }
    else {
      *(int *)(*(long *)(lVar30 + 0x50) + (long)(int)~local_15c * 4) = (int)plVar54[0x13];
    }
  }
  if (-1 < *(char *)(param_2 + 6)) {
    iVar56 = (int)plVar54[0x13];
    uVar60 = *(undefined4 *)(param_3 + (long)iVar50 * 4);
    sVar62 = *(short *)(param_2 + 7);
    if (iVar56 < *(int *)((long)plVar54 + 0x9c)) {
      puVar34 = (undefined4 *)(plVar54[0x12] + (long)iVar56 * 0x18);
      *(int *)(plVar54 + 0x13) = iVar56 + 1;
      *puVar34 = 0x5f;
      puVar34[1] = param_6 + 1;
      puVar34[2] = (int)sVar62;
      puVar34[3] = uVar60;
      *(undefined8 *)(puVar34 + 4) = 0;
    }
    else {
      growOp3(plVar54,0x5f);
    }
    if (!bVar17) {
      sqlite3TableAffinity(plVar54,param_2,0);
    }
  }
  *param_11 = local_184;
  return;
}

