
void constructAutomaticIndex(long *param_1,long *param_2,long param_3,ulong param_4,long param_5)

{
  short sVar1;
  ____u8 puVar2;
  ____u8 puVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  int iVar6;
  byte bVar7;
  short sVar8;
  bool bVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  undefined8 uVar13;
  ____u8 dest;
  undefined8 *puVar14;
  int *piVar15;
  char cVar16;
  undefined1 *puVar17;
  ulong uVar18;
  char *pcVar19;
  undefined4 *puVar20;
  undefined8 *puVar21;
  ulong uVar22;
  uint uVar23;
  long lVar24;
  uint uVar25;
  int iVar26;
  ulong uVar27;
  long *plVar28;
  long *plVar29;
  int iVar30;
  ulong uVar31;
  long *plVar32;
  long lVar33;
  usize len;
  int iVar34;
  long *plVar35;
  ulong uVar36;
  ulong uVar37;
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  uint5 uVar40;
  undefined1 auVar41 [16];
  uint5 uVar42;
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  byte bVar53;
  byte bVar54;
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar49 [16];
  undefined1 auVar50 [16];
  undefined1 auVar51 [16];
  undefined1 auVar52 [16];
  undefined1 auVar55 [16];
  undefined1 auVar56 [16];
  undefined1 auVar57 [16];
  undefined1 auVar58 [16];
  undefined1 auVar59 [16];
  undefined1 auVar60 [16];
  undefined1 auVar61 [16];
  undefined1 auVar62 [16];
  undefined1 auVar63 [16];
  undefined1 auVar64 [16];
  undefined1 auVar65 [16];
  undefined1 auVar66 [16];
  undefined1 auVar67 [16];
  undefined1 auVar68 [16];
  undefined1 auVar69 [16];
  undefined1 auVar70 [16];
  undefined1 auVar71 [16];
  undefined1 auVar72 [16];
  ulong local_e8;
  int local_e0;
  long local_a0;
  undefined1 auStack_90 [8];
  code *local_88;
  code *pcStack_80;
  short local_6c;
  undefined4 local_68;
  
  plVar28 = (long *)param_1[2];
  local_e0 = (int)plVar28[0x13];
  if (local_e0 < *(int *)((long)plVar28 + 0x9c)) {
    puVar17 = (undefined1 *)(plVar28[0x12] + (long)local_e0 * 0x18);
    *(int *)(plVar28 + 0x13) = local_e0 + 1;
    *puVar17 = 0x11;
    *(undefined8 *)(puVar17 + 9) = 0;
    *(undefined8 *)(puVar17 + 1) = 0;
    *(undefined8 *)(puVar17 + 0x10) = 0;
  }
  else {
    local_e0 = growOp3(plVar28,0x11,0,0,0);
  }
  plVar29 = (long *)param_2[4];
  plVar35 = *(long **)(param_5 + 0x50);
  plVar32 = plVar29 + (long)*(int *)((long)param_2 + 0x14) * 7;
  puVar21 = *(undefined8 **)(param_3 + 0x20);
  if (*(int *)((long)param_2 + 0x14) < 1) {
    local_a0 = 0;
    iVar11 = 0;
    uVar36 = 0xffffffffffffffff;
  }
  else {
    iVar11 = 0;
    uVar36 = 0;
    bVar9 = false;
    local_a0 = 0;
    do {
      if (((*plVar35 == 0) && ((*(ushort *)((long)plVar29 + 0x12) >> 1 & 1) == 0)) &&
         (lVar33 = *plVar29, (*(byte *)(lVar33 + 4) & 1) == 0)) {
        local_6c = 3;
        local_68 = *(undefined4 *)(param_3 + 0x40);
        local_88 = exprNodeIsConstant;
        pcStack_80 = sqlite3SelectWalkFail;
        walkExpr(auStack_90,lVar33);
        if (local_6c != 0) {
          uVar13 = exprDup(*param_1,lVar33,0,0);
          local_a0 = sqlite3ExprAnd(param_1,local_a0,uVar13);
        }
      }
      if ((((*(int *)((long)plVar29 + 0x1c) == *(int *)(param_3 + 0x40)) &&
           ((*(ushort *)((long)plVar29 + 0x14) & 0x82) != 0)) &&
          (((*(byte *)(param_3 + 0x3c) >> 3 & 1) == 0 ||
           (((*(ushort *)((long)plVar29 + 0x14) >> 7 & 1) == 0 ||
            ((*(uint *)(*plVar29 + 4) & 1) != 0)))))) && ((plVar29[5] & param_4) == 0)) {
        uVar23 = *(uint *)(plVar29 + 4);
        uVar18 = (ulong)uVar23;
        if ((-1 < (int)uVar23) &&
           (iVar10 = sqlite3IndexAffinityOk
                               (*plVar29,*(undefined1 *)
                                          (*(long *)(*(long *)(param_3 + 0x20) + 8) + uVar18 * 0x10
                                          + 9)), iVar10 != 0)) {
          uVar37 = 0x8000000000000000;
          if (uVar23 < 0x40) {
            uVar37 = 1L << (uVar18 & 0x3f);
          }
          if (!bVar9) {
            sqlite3_log(0x11c,"automatic index on %s(%s)",*puVar21,
                        *(undefined8 *)(puVar21[1] + uVar18 * 0x10));
          }
          if ((uVar37 & uVar36) == 0) {
            iVar10 = whereLoopResize(*param_1,plVar35,iVar11 + 1);
            uVar23 = DAT_0111a8a0;
            if (iVar10 != 0) goto joined_r0x010c54ac;
            uVar36 = uVar37 | uVar36;
            bVar9 = true;
            *(long **)(plVar35[7] + (long)iVar11 * 8) = plVar29;
            iVar11 = iVar11 + 1;
          }
          else {
            bVar9 = true;
          }
        }
      }
      plVar29 = plVar29 + 7;
    } while (plVar29 < plVar32);
    uVar36 = ~uVar36 | 0x8000000000000000;
  }
  *(short *)(plVar35 + 3) = (short)iVar11;
  *(short *)((long)plVar35 + 0x2c) = (short)iVar11;
  sVar8 = *(short *)((long)puVar21 + 0x36);
  uVar18 = *(ulong *)(param_3 + 0x58);
  *(undefined4 *)(plVar35 + 5) = 0x4241;
  uVar36 = uVar18 & uVar36;
  uVar25 = (uint)sVar8;
  uVar23 = uVar25;
  if (0x3e < sVar8) {
    uVar23 = 0x3f;
  }
  uVar37 = (ulong)uVar23;
  if (0 < (int)uVar25) {
    if ((int)uVar25 < 8) {
      uVar22 = 0;
    }
    else {
      auVar41._8_8_ = uVar36;
      auVar41._0_8_ = uVar36;
      auVar39._8_8_ = 0xfffffffffffffffd;
      auVar39._0_8_ = 0xfffffffffffffffe;
      auVar38 = NEON_ushl(auVar41,auVar39,8);
      auVar63._8_8_ = 0xfffffffffffffff9;
      auVar63._0_8_ = 0xfffffffffffffffa;
      auVar39 = NEON_ushl(auVar41,ZEXT816(0xffffffffffffffff) << 0x40,8);
      auVar70._8_8_ = 0xfffffffffffffffb;
      auVar70._0_8_ = 0xfffffffffffffffc;
      auVar61 = NEON_ushl(auVar41,auVar63,8);
      uVar22 = uVar37 & 0x38;
      auVar46 = NEON_ushl(auVar41,auVar70,8);
      uVar40 = CONCAT14(auVar39[8],(uint)(auVar39[0] & 1)) & 0x1ffffffff;
      bVar53 = auVar38[0] & 1;
      bVar54 = auVar38[8] & 1;
      auVar46._0_5_ = CONCAT14(auVar46[8],(uint)(auVar46[0] & 1)) & 0x1ffffffff;
      auVar46._5_3_ = 0;
      auVar46[8] = auVar61[0] & 1;
      auVar46._9_3_ = 0;
      auVar46[0xc] = auVar61[8] & 1;
      auVar46._13_3_ = 0;
      auVar61._0_4_ = (int)uVar40 + iVar11;
      bVar7 = (byte)(uVar40 >> 0x20);
      auVar61[4] = bVar7;
      auVar61._5_3_ = 0;
      auVar61[8] = bVar53;
      auVar61._9_3_ = 0;
      auVar61[0xc] = bVar54;
      auVar61._13_3_ = 0;
      auVar38 = auVar46;
      if (uVar22 != 8) {
        auVar47._8_8_ = 0xfffffffffffffff5;
        auVar47._0_8_ = 0xfffffffffffffff6;
        auVar55._8_8_ = 0xfffffffffffffff7;
        auVar55._0_8_ = 0xfffffffffffffff8;
        auVar62._8_8_ = 0xfffffffffffffff1;
        auVar62._0_8_ = 0xfffffffffffffff2;
        auVar69._8_8_ = 0xfffffffffffffff3;
        auVar69._0_8_ = 0xfffffffffffffff4;
        auVar38 = NEON_ushl(auVar41,auVar47,8);
        auVar39 = NEON_ushl(auVar41,auVar55,8);
        auVar63 = NEON_ushl(auVar41,auVar62,8);
        auVar70 = NEON_ushl(auVar41,auVar69,8);
        uVar42 = CONCAT14(auVar39[8],(uint)(auVar39[0] & 1)) & 0x1ffffffff;
        uVar40 = CONCAT14(auVar70[8],(uint)(auVar70[0] & 1)) & 0x1ffffffff;
        auVar61._0_4_ = (int)uVar42 + auVar61._0_4_;
        auVar61._4_4_ = (uint)(byte)(uVar42 >> 0x20) + (uint)bVar7;
        auVar61._8_4_ = (uint)(auVar38[0] & 1) + (uint)bVar53;
        auVar61._12_4_ = (uint)(auVar38[8] & 1) + (uint)bVar54;
        auVar38._0_4_ = (int)uVar40 + (int)auVar46._0_5_;
        auVar38._4_4_ = (uint)(byte)(uVar40 >> 0x20) + (uint)(byte)(auVar46._0_5_ >> 0x20);
        auVar38._8_4_ = (uint)(auVar63[0] & 1) + (uint)auVar46[8];
        auVar38._12_4_ = (uint)(auVar63[8] & 1) + (uint)auVar46[0xc];
        if (uVar22 != 0x10) {
          auVar43._8_8_ = 0xffffffffffffffed;
          auVar43._0_8_ = 0xffffffffffffffee;
          auVar48._8_8_ = 0xffffffffffffffef;
          auVar48._0_8_ = 0xfffffffffffffff0;
          auVar56._8_8_ = 0xffffffffffffffe9;
          auVar56._0_8_ = 0xffffffffffffffea;
          auVar64._8_8_ = 0xffffffffffffffeb;
          auVar64._0_8_ = 0xffffffffffffffec;
          auVar39 = NEON_ushl(auVar41,auVar43,8);
          auVar46 = NEON_ushl(auVar41,auVar48,8);
          auVar63 = NEON_ushl(auVar41,auVar56,8);
          auVar70 = NEON_ushl(auVar41,auVar64,8);
          uVar40 = CONCAT14(auVar46[8],(uint)(auVar46[0] & 1)) & 0x1ffffffff;
          uVar42 = CONCAT14(auVar70[8],(uint)(auVar70[0] & 1)) & 0x1ffffffff;
          auVar61._0_4_ = (int)uVar40 + auVar61._0_4_;
          auVar61._4_4_ = (uint)(byte)(uVar40 >> 0x20) + auVar61._4_4_;
          auVar61._8_4_ = (uint)(auVar39[0] & 1) + auVar61._8_4_;
          auVar61._12_4_ = (uint)(auVar39[8] & 1) + auVar61._12_4_;
          auVar38._0_4_ = (int)uVar42 + auVar38._0_4_;
          auVar38._4_4_ = (uint)(byte)(uVar42 >> 0x20) + auVar38._4_4_;
          auVar38._8_4_ = (uint)(auVar63[0] & 1) + auVar38._8_4_;
          auVar38._12_4_ = (uint)(auVar63[8] & 1) + auVar38._12_4_;
          if (uVar22 != 0x18) {
            auVar49._8_8_ = 0xffffffffffffffe5;
            auVar49._0_8_ = 0xffffffffffffffe6;
            auVar57._8_8_ = 0xffffffffffffffe7;
            auVar57._0_8_ = 0xffffffffffffffe8;
            auVar65._8_8_ = 0xffffffffffffffe1;
            auVar65._0_8_ = 0xffffffffffffffe2;
            auVar71._8_8_ = 0xffffffffffffffe3;
            auVar71._0_8_ = 0xffffffffffffffe4;
            auVar39 = NEON_ushl(auVar41,auVar49,8);
            auVar46 = NEON_ushl(auVar41,auVar57,8);
            auVar63 = NEON_ushl(auVar41,auVar65,8);
            auVar70 = NEON_ushl(auVar41,auVar71,8);
            uVar42 = CONCAT14(auVar46[8],(uint)(auVar46[0] & 1)) & 0x1ffffffff;
            uVar40 = CONCAT14(auVar70[8],(uint)(auVar70[0] & 1)) & 0x1ffffffff;
            auVar61._0_4_ = (int)uVar42 + auVar61._0_4_;
            auVar61._4_4_ = (uint)(byte)(uVar42 >> 0x20) + auVar61._4_4_;
            auVar61._8_4_ = (uint)(auVar39[0] & 1) + auVar61._8_4_;
            auVar61._12_4_ = (uint)(auVar39[8] & 1) + auVar61._12_4_;
            auVar38._0_4_ = (int)uVar40 + auVar38._0_4_;
            auVar38._4_4_ = (uint)(byte)(uVar40 >> 0x20) + auVar38._4_4_;
            auVar38._8_4_ = (uint)(auVar63[0] & 1) + auVar38._8_4_;
            auVar38._12_4_ = (uint)(auVar63[8] & 1) + auVar38._12_4_;
            if (uVar22 != 0x20) {
              auVar44._8_8_ = 0xffffffffffffffdd;
              auVar44._0_8_ = 0xffffffffffffffde;
              auVar50._8_8_ = 0xffffffffffffffdf;
              auVar50._0_8_ = 0xffffffffffffffe0;
              auVar58._8_8_ = 0xffffffffffffffd9;
              auVar58._0_8_ = 0xffffffffffffffda;
              auVar66._8_8_ = 0xffffffffffffffdb;
              auVar66._0_8_ = 0xffffffffffffffdc;
              auVar39 = NEON_ushl(auVar41,auVar44,8);
              auVar46 = NEON_ushl(auVar41,auVar50,8);
              auVar63 = NEON_ushl(auVar41,auVar58,8);
              auVar70 = NEON_ushl(auVar41,auVar66,8);
              uVar40 = CONCAT14(auVar46[8],(uint)(auVar46[0] & 1)) & 0x1ffffffff;
              uVar42 = CONCAT14(auVar70[8],(uint)(auVar70[0] & 1)) & 0x1ffffffff;
              auVar61._0_4_ = (int)uVar40 + auVar61._0_4_;
              auVar61._4_4_ = (uint)(byte)(uVar40 >> 0x20) + auVar61._4_4_;
              auVar61._8_4_ = (uint)(auVar39[0] & 1) + auVar61._8_4_;
              auVar61._12_4_ = (uint)(auVar39[8] & 1) + auVar61._12_4_;
              auVar38._0_4_ = (int)uVar42 + auVar38._0_4_;
              auVar38._4_4_ = (uint)(byte)(uVar42 >> 0x20) + auVar38._4_4_;
              auVar38._8_4_ = (uint)(auVar63[0] & 1) + auVar38._8_4_;
              auVar38._12_4_ = (uint)(auVar63[8] & 1) + auVar38._12_4_;
              if (uVar22 != 0x28) {
                auVar51._8_8_ = 0xffffffffffffffd5;
                auVar51._0_8_ = 0xffffffffffffffd6;
                auVar59._8_8_ = 0xffffffffffffffd7;
                auVar59._0_8_ = 0xffffffffffffffd8;
                auVar67._8_8_ = 0xffffffffffffffd1;
                auVar67._0_8_ = 0xffffffffffffffd2;
                auVar72._8_8_ = 0xffffffffffffffd3;
                auVar72._0_8_ = 0xffffffffffffffd4;
                auVar39 = NEON_ushl(auVar41,auVar51,8);
                auVar46 = NEON_ushl(auVar41,auVar59,8);
                auVar63 = NEON_ushl(auVar41,auVar67,8);
                auVar70 = NEON_ushl(auVar41,auVar72,8);
                uVar42 = CONCAT14(auVar46[8],(uint)(auVar46[0] & 1)) & 0x1ffffffff;
                uVar40 = CONCAT14(auVar70[8],(uint)(auVar70[0] & 1)) & 0x1ffffffff;
                auVar61._0_4_ = (int)uVar42 + auVar61._0_4_;
                auVar61._4_4_ = (uint)(byte)(uVar42 >> 0x20) + auVar61._4_4_;
                auVar61._8_4_ = (uint)(auVar39[0] & 1) + auVar61._8_4_;
                auVar61._12_4_ = (uint)(auVar39[8] & 1) + auVar61._12_4_;
                auVar38._0_4_ = (int)uVar40 + auVar38._0_4_;
                auVar38._4_4_ = (uint)(byte)(uVar40 >> 0x20) + auVar38._4_4_;
                auVar38._8_4_ = (uint)(auVar63[0] & 1) + auVar38._8_4_;
                auVar38._12_4_ = (uint)(auVar63[8] & 1) + auVar38._12_4_;
                if (uVar22 != 0x30) {
                  auVar45._8_8_ = 0xffffffffffffffcd;
                  auVar45._0_8_ = 0xffffffffffffffce;
                  auVar52._8_8_ = 0xffffffffffffffcf;
                  auVar52._0_8_ = 0xffffffffffffffd0;
                  auVar60._8_8_ = 0xffffffffffffffc9;
                  auVar60._0_8_ = 0xffffffffffffffca;
                  auVar68._8_8_ = 0xffffffffffffffcb;
                  auVar68._0_8_ = 0xffffffffffffffcc;
                  auVar46 = NEON_ushl(auVar41,auVar45,8);
                  auVar63 = NEON_ushl(auVar41,auVar52,8);
                  auVar70 = NEON_ushl(auVar41,auVar60,8);
                  auVar39 = NEON_ushl(auVar41,auVar68,8);
                  uVar42 = CONCAT14(auVar63[8],(uint)(auVar63[0] & 1)) & 0x1ffffffff;
                  uVar40 = CONCAT14(auVar39[8],(uint)(auVar39[0] & 1)) & 0x1ffffffff;
                  auVar61._0_4_ = (int)uVar42 + auVar61._0_4_;
                  auVar61._4_4_ = (uint)(byte)(uVar42 >> 0x20) + auVar61._4_4_;
                  auVar61._8_4_ = (uint)(auVar46[0] & 1) + auVar61._8_4_;
                  auVar61._12_4_ = (uint)(auVar46[8] & 1) + auVar61._12_4_;
                  auVar38._0_4_ = (int)uVar40 + auVar38._0_4_;
                  auVar38._4_4_ = (uint)(byte)(uVar40 >> 0x20) + auVar38._4_4_;
                  auVar38._8_4_ = (uint)(auVar70[0] & 1) + auVar38._8_4_;
                  auVar38._12_4_ = (uint)(auVar70[8] & 1) + auVar38._12_4_;
                }
              }
            }
          }
        }
      }
      iVar11 = auVar38._0_4_ + auVar61._0_4_ + auVar38._4_4_ + auVar61._4_4_ +
               auVar38._8_4_ + auVar61._8_4_ + auVar38._12_4_ + auVar61._12_4_;
      if (uVar22 == uVar37) goto LAB_010c4bd8;
    }
    do {
      uVar31 = uVar22 & 0x3f;
      uVar22 = uVar22 + 1;
      iVar11 = ((uint)(uVar36 >> uVar31) & 1) + iVar11;
    } while (uVar37 != uVar22);
  }
LAB_010c4bd8:
  iVar10 = sVar8 + -0x3e;
  if (-1 < (long)uVar18) {
    iVar10 = 1;
  }
  uVar25 = iVar10 + iVar11;
  uVar18 = (ulong)uVar25;
  uVar22 = -((ulong)(uVar25 >> 0xf) & 1) & 0xfffffffffffe0000 | (uVar18 & 0xffff) << 1;
  uVar31 = -((ulong)(uVar25 >> 0xf) & 1) & 0xfffffffffff80000 | (uVar18 & 0xffff) << 3;
  sVar1 = (short)uVar25;
  len = (usize)(int)((int)uVar31 + ((int)uVar22 * 2 + (int)sVar1 + 9U & 0xfffffff8) + 0x70);
  if (*param_1 == 0) {
    dest = (____u8)sqlite3Malloc(len);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(*param_1,len);
  }
  uVar23 = DAT_0111a8a0;
  if (dest == (____u8)0x0) goto joined_r0x010c54ac;
  fastMemset(dest,0,len);
  puVar2 = dest + 0x70;
  uVar27 = 0;
  puVar3 = puVar2 + uVar31;
  *(____u8 *)(dest + 8) = puVar3 + uVar22 + 2;
  *(____u8 *)(dest + 0x10) = puVar3;
  *(____u8 *)(dest + 0x38) = puVar3 + uVar22 + 2 + uVar22;
  *(____u8 *)(dest + 0x40) = puVar2;
  *(short *)(dest + 0x60) = sVar1;
  *(short *)(dest + 0x5e) = sVar1 + -1;
  plVar35[4] = (long)dest;
  plVar29 = (long *)param_2[4];
  *(char **)dest = "auto-index";
  *(undefined8 **)(dest + 0x18) = puVar21;
  if (plVar29 < plVar32) {
    uVar27 = 0;
    local_e8 = 0;
    do {
      if ((((*(int *)((long)plVar29 + 0x1c) == *(int *)(param_3 + 0x40)) &&
           ((*(ushort *)((long)plVar29 + 0x14) & 0x82) != 0)) &&
          (((*(byte *)(param_3 + 0x3c) >> 3 & 1) == 0 ||
           (((*(ushort *)((long)plVar29 + 0x14) >> 7 & 1) == 0 ||
            ((*(uint *)(*plVar29 + 4) & 1) != 0)))))) && ((plVar29[5] & param_4) == 0)) {
        uVar23 = *(uint *)(plVar29 + 4);
        if (-1 < (int)uVar23) {
          lVar33 = *plVar29;
          iVar11 = sqlite3IndexAffinityOk
                             (lVar33,*(undefined1 *)
                                      (*(long *)(*(long *)(param_3 + 0x20) + 8) +
                                       (ulong)uVar23 * 0x10 + 9));
          if (iVar11 != 0) {
            uVar22 = 0x8000000000000000;
            if (uVar23 < 0x40) {
              uVar22 = 1L << ((ulong)uVar23 & 0x3f);
            }
            if ((uVar22 & local_e8) == 0) {
              iVar11 = (int)uVar27;
              *(short *)(*(long *)(dest + 8) + (long)iVar11 * 2) = (short)uVar23;
              puVar14 = (undefined8 *)sqlite3ExprCompareCollSeq(param_1,lVar33);
              if (puVar14 == (undefined8 *)0x0) {
                pcVar19 = "BINARY";
              }
              else {
                pcVar19 = (char *)*puVar14;
              }
              local_e8 = uVar22 | local_e8;
              *(char **)(*(long *)(dest + 0x40) + (long)iVar11 * 8) = pcVar19;
              uVar27 = (ulong)(iVar11 + 1);
            }
          }
        }
      }
      plVar29 = plVar29 + 7;
    } while (plVar29 < plVar32);
  }
  if (0 < sVar8) {
    uVar22 = 0;
    do {
      if ((uVar36 >> (uVar22 & 0x3f) & 1) != 0) {
        lVar33 = *(long *)(dest + 0x40);
        iVar11 = (int)uVar27;
        *(short *)(*(long *)(dest + 8) + (long)iVar11 * 2) = (short)uVar22;
        *(char **)(lVar33 + (long)iVar11 * 8) = "BINARY";
        uVar27 = (ulong)(iVar11 + 1);
      }
      uVar22 = uVar22 + 1;
    } while (uVar37 != uVar22);
  }
  if (*(long *)(param_3 + 0x58) < 0) {
    lVar24 = *(long *)(dest + 8);
    lVar33 = *(long *)(dest + 0x40);
    if (0x3f < *(short *)((long)puVar21 + 0x36)) {
      uVar27 = (ulong)(int)uVar27;
      iVar11 = 0x3f;
      do {
        *(short *)(lVar24 + uVar27 * 2) = (short)iVar11;
        iVar11 = iVar11 + 1;
        sVar8 = *(short *)((long)puVar21 + 0x36);
        *(char **)(lVar33 + uVar27 * 8) = "BINARY";
        uVar27 = uVar27 + 1;
      } while (iVar11 < sVar8);
    }
  }
  else {
    lVar24 = *(long *)(dest + 8);
    lVar33 = *(long *)(dest + 0x40);
  }
  iVar26 = (int)uVar27;
  *(undefined2 *)(lVar24 + (long)iVar26 * 2) = 0xffff;
  iVar30 = *(int *)((long)param_1 + 0x34);
  iVar11 = (int)plVar28[0x13];
  iVar10 = *(int *)((long)plVar28 + 0x9c);
  *(char **)(lVar33 + (long)iVar26 * 8) = "BINARY";
  *(int *)((long)param_1 + 0x34) = iVar30 + 1;
  *(int *)(param_5 + 8) = iVar30;
  if (iVar11 < iVar10) {
    puVar20 = (undefined4 *)(plVar28[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar28 + 0x13) = iVar11 + 1;
    *puVar20 = 0x72;
    puVar20[1] = iVar30;
    puVar20[2] = uVar25;
    puVar20[3] = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar28,0x72,iVar30,uVar18,0);
  }
  plVar29 = (long *)param_1[2];
  piVar15 = (int *)sqlite3KeyInfoOfIndex(param_1,dest);
  if (piVar15 != (int *)0x0) {
    if (*(char *)(*plVar29 + 99) == '\0') {
      lVar33 = plVar29[0x12] + (long)(int)plVar29[0x13] * 0x18;
      *(undefined1 *)(lVar33 + -0x17) = 0xf7;
      *(int **)(lVar33 + -8) = piVar15;
    }
    else if ((*(long *)(*plVar29 + 0x2f8) == 0) &&
            (iVar11 = *piVar15, *piVar15 = iVar11 + -1, iVar11 + -1 == 0)) {
      lVar33 = *(long *)(piVar15 + 4);
      if (lVar33 == 0) {
LAB_010c54d8:
        if (sqlite3Config != 0) {
          iVar11 = (*DAT_01118580)();
          sqlite3Stat = sqlite3Stat - iVar11;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(piVar15);
      }
      else if (*(long *)(lVar33 + 0x2f8) == 0) {
        if (*(int **)(lVar33 + 0x1e8) <= piVar15) goto LAB_010c54d8;
        if (piVar15 < *(int **)(lVar33 + 0x1d8)) {
          if (piVar15 < *(int **)(lVar33 + 0x1e0)) goto LAB_010c54d8;
          uVar13 = *(undefined8 *)(lVar33 + 0x1c0);
          *(int **)(lVar33 + 0x1c0) = piVar15;
          *(undefined8 *)piVar15 = uVar13;
        }
        else {
          uVar13 = *(undefined8 *)(lVar33 + 0x1d0);
          *(int **)(lVar33 + 0x1d0) = piVar15;
          *(undefined8 *)piVar15 = uVar13;
        }
      }
      else {
        measureAllocationSize(lVar33,piVar15);
      }
    }
  }
  lVar33 = *(long *)(*param_2 + 8) + (ulong)*(byte *)(param_5 + 0x34) * 0x70;
  iVar11 = (int)plVar28[0x13];
  if ((*(ushort *)(lVar33 + 0x45) >> 4 & 1) == 0) {
    uVar4 = *(undefined4 *)(param_5 + 4);
    if (iVar11 < *(int *)((long)plVar28 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar28[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar28 + 0x13) = iVar11 + 1;
      *puVar20 = 0x26;
      puVar20[1] = uVar4;
      *(undefined8 *)(puVar20 + 2) = 0;
      *(undefined8 *)(puVar20 + 4) = 0;
      iVar30 = 0;
      iVar10 = iVar11;
    }
    else {
      iVar10 = growOp3(plVar28,0x26,uVar4,0,0);
      iVar30 = 0;
    }
joined_r0x010c5120:
    iVar11 = iVar30;
    if (local_a0 != 0) goto LAB_010c500c;
LAB_010c5124:
    iVar30 = -1;
    cVar16 = *(char *)((long)param_1 + 0x1f);
    if (cVar16 != '\0') goto LAB_010c5044;
LAB_010c5130:
    iVar34 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar34;
  }
  else {
    uVar4 = *(undefined4 *)(lVar33 + 0x3c);
    if (iVar11 < *(int *)((long)plVar28 + 0x9c)) {
      puVar17 = (undefined1 *)(plVar28[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar28 + 0x13) = iVar11 + 1;
      *puVar17 = 0x46;
      *(undefined8 *)(puVar17 + 9) = 0;
      *(undefined8 *)(puVar17 + 1) = 0;
      *(undefined8 *)(puVar17 + 0x10) = 0;
    }
    else {
      iVar11 = growOp3(plVar28,0x46,0,0,0);
    }
    iVar10 = (int)plVar28[0x13];
    uVar5 = *(undefined4 *)(lVar33 + 0x38);
    if (iVar10 < *(int *)((long)plVar28 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar28[0x12] + (long)iVar10 * 0x18);
      *(int *)(plVar28 + 0x13) = iVar10 + 1;
      *puVar20 = 0xd;
      puVar20[1] = uVar4;
      puVar20[2] = 0;
      puVar20[3] = uVar5;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar28,0xd,uVar4,0);
    }
    iVar10 = (int)plVar28[0x13];
    if (*(int *)((long)plVar28 + 0x9c) <= iVar10) {
      iVar10 = growOp3(plVar28,0xe,uVar4,0,0);
      iVar30 = iVar11;
      goto joined_r0x010c5120;
    }
    puVar20 = (undefined4 *)(plVar28[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar28 + 0x13) = iVar10 + 1;
    *puVar20 = 0xe;
    puVar20[1] = uVar4;
    *(undefined8 *)(puVar20 + 2) = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
    if (local_a0 == 0) goto LAB_010c5124;
LAB_010c500c:
    iVar30 = *(int *)((long)param_1 + 0x44);
    *(int *)((long)param_1 + 0x44) = iVar30 + -1;
    sqlite3ExprIfFalse(param_1,local_a0,iVar30 + -1,0x10);
    iVar30 = -iVar30;
    *(uint *)(plVar35 + 5) = *(uint *)(plVar35 + 5) | 0x20000;
    cVar16 = *(char *)((long)param_1 + 0x1f);
    if (cVar16 == '\0') goto LAB_010c5130;
LAB_010c5044:
    *(byte *)((long)param_1 + 0x1f) = cVar16 - 1U;
    iVar34 = *(int *)((long)param_1 + (ulong)(byte)(cVar16 - 1U) * 4 + 200);
  }
  iVar12 = sqlite3GenerateIndexKey(param_1,dest,*(undefined4 *)(param_5 + 4),iVar34,0,0,0,0);
  iVar6 = (int)plVar28[0x13];
  uVar4 = *(undefined4 *)(param_5 + 8);
  if (iVar6 < *(int *)((long)plVar28 + 0x9c)) {
    puVar20 = (undefined4 *)(plVar28[0x12] + (long)iVar6 * 0x18);
    *(int *)(plVar28 + 0x13) = iVar6 + 1;
    *puVar20 = 0x88;
    puVar20[1] = uVar4;
    puVar20[2] = iVar34;
    puVar20[3] = 0;
    *(undefined8 *)(puVar20 + 4) = 0;
  }
  else {
    growOp3(plVar28,0x88,uVar4,iVar34,0);
  }
  uVar23 = *(uint *)(plVar28 + 0x13);
  if (0 < (int)uVar23) {
    *(undefined2 *)(plVar28[0x12] + (ulong)uVar23 * 0x18 + -0x16) = 0x10;
  }
  if (local_a0 == 0) {
LAB_010c51f8:
    if ((*(ushort *)(lVar33 + 0x45) >> 4 & 1) == 0) goto LAB_010c5200;
LAB_010c5294:
    if (iVar11 < 0) {
      iVar11 = (int)plVar28[0x13] + -1;
    }
    if (*(char *)(*plVar28 + 99) == '\0') {
      puVar17 = (undefined1 *)(plVar28[0x12] + (long)iVar11 * 0x18);
    }
    else {
      puVar17 = &sqlite3VdbeGetOp_dummy;
    }
    plVar29 = (long *)param_1[2];
    *(int *)(puVar17 + 8) = iVar12 + iVar26;
    iVar11 = iVar10;
    if (iVar10 < 0) {
      iVar11 = (int)plVar29[0x13] + -1;
    }
    if (*(char *)(*plVar29 + 99) == '\0') {
      puVar17 = (undefined1 *)(plVar29[0x12] + (long)iVar11 * 0x18);
    }
    else {
      puVar17 = &sqlite3VdbeGetOp_dummy;
    }
    if ((*(char *)(*param_1 + 99) == '\0') &&
       (iVar11 = (int)plVar29[0x13] - iVar10, iVar11 != 0 && iVar10 <= (int)plVar29[0x13])) {
      iVar6 = *(int *)(lVar33 + 0x40);
      piVar15 = (int *)(puVar17 + 8);
      iVar30 = *(int *)(param_5 + 4);
      iVar26 = *(int *)(param_5 + 8);
      do {
        if (piVar15[-1] == iVar30) {
          if ((char)piVar15[-2] == -0x7b) {
            *(undefined1 *)(piVar15 + -2) = 0x7c;
            piVar15[-1] = iVar26;
          }
          else if ((char)piVar15[-2] == '\\') {
            iVar12 = piVar15[1];
            *(undefined1 *)(piVar15 + -2) = 0x4e;
            piVar15[1] = 0;
            piVar15[-1] = *piVar15 + iVar6;
            *piVar15 = iVar12;
          }
        }
        iVar11 = iVar11 + -1;
        piVar15 = piVar15 + 6;
      } while (iVar11 != 0);
    }
    iVar11 = (int)plVar28[0x13];
    if (iVar11 < *(int *)((long)plVar28 + 0x9c)) {
      puVar21 = (undefined8 *)(plVar28[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar28 + 0x13) = iVar11 + 1;
      *puVar21 = 0xb;
      *(int *)(puVar21 + 1) = iVar10;
      *(undefined4 *)((long)puVar21 + 0xc) = 0;
      puVar21[2] = 0;
    }
    else {
      growOp3(plVar28,0xb,0,iVar10,0);
    }
    *(ushort *)(lVar33 + 0x45) = *(ushort *)(lVar33 + 0x45) & 0xffef;
    uVar23 = *(uint *)(plVar28 + 0x13);
  }
  else {
    lVar24 = plVar28[3];
    if (-1 < *(int *)(lVar24 + 0x44) + *(int *)(lVar24 + 0x48)) {
      *(uint *)(*(long *)(lVar24 + 0x50) + (long)iVar30 * 4) = uVar23;
      goto LAB_010c51f8;
    }
    resizeResolveLabel(lVar24,plVar28,iVar30);
    if ((*(ushort *)(lVar33 + 0x45) >> 4 & 1) != 0) goto LAB_010c5294;
LAB_010c5200:
    iVar11 = (int)plVar28[0x13];
    uVar4 = *(undefined4 *)(param_5 + 4);
    if (iVar11 < *(int *)((long)plVar28 + 0x9c)) {
      puVar20 = (undefined4 *)(plVar28[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar28 + 0x13) = iVar11 + 1;
      *puVar20 = 5;
      puVar20[1] = uVar4;
      puVar20[2] = iVar10 + 1;
      puVar20[3] = 0;
      *(undefined8 *)(puVar20 + 4) = 0;
    }
    else {
      growOp3(plVar28,5,uVar4,iVar10 + 1,0);
    }
    uVar23 = *(uint *)(plVar28 + 0x13);
    if (0 < (int)uVar23) {
      *(undefined2 *)(plVar28[0x12] + (ulong)uVar23 * 0x18 + -0x16) = 3;
    }
  }
  cVar16 = *(char *)(*plVar28 + 99);
  uVar25 = uVar23;
  if (cVar16 == '\0') {
    iVar11 = uVar23 - 1;
    if (-1 < iVar10) {
      iVar11 = iVar10;
    }
    *(uint *)(plVar28[0x12] + (long)iVar11 * 0x18 + 8) = uVar23;
    uVar25 = DAT_0111a8a0;
  }
  DAT_0111a8a0 = uVar25;
  if (iVar34 != 0) {
    bVar7 = *(byte *)((long)param_1 + 0x1f);
    if (bVar7 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar7 + 1;
      *(int *)((long)param_1 + (ulong)bVar7 * 4 + 200) = iVar34;
      uVar23 = *(uint *)(plVar28 + 0x13);
    }
  }
  if (cVar16 == '\0') {
    iVar11 = uVar23 - 1;
    if (-1 < local_e0) {
      iVar11 = local_e0;
    }
    *(uint *)(plVar28[0x12] + (long)iVar11 * 0x18 + 8) = uVar23;
    uVar23 = DAT_0111a8a0;
  }
joined_r0x010c54ac:
  DAT_0111a8a0 = uVar23;
  if (local_a0 != 0) {
    sqlite3ExprDeleteNN(*param_1);
  }
  return;
}

