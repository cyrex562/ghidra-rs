
void FUN_1400ba320(undefined **param_1,longlong *param_2,longlong param_3,int param_4,int param_5,
                  uint param_6,int param_7,char param_8,byte param_9,uint param_10,
                  undefined4 *param_11,longlong param_12,longlong *param_13)

{
  char cVar1;
  byte bVar2;
  undefined2 uVar3;
  int *piVar4;
  longlong *plVar5;
  undefined *puVar6;
  int iVar7;
  int iVar8;
  byte *pbVar9;
  longlong lVar10;
  uint7 uVar18;
  undefined **ppuVar11;
  undefined8 *puVar12;
  undefined1 (*pauVar13) [16];
  longlong *plVar14;
  undefined8 uVar15;
  longlong lVar16;
  undefined **ppuVar17;
  byte bVar19;
  longlong *plVar20;
  ulonglong uVar21;
  undefined1 *puVar22;
  undefined1 uVar23;
  undefined4 uVar24;
  char *pcVar25;
  longlong lVar26;
  byte *pbVar27;
  uint *puVar28;
  int iVar29;
  longlong lVar30;
  ushort uVar31;
  int iVar32;
  ushort uVar33;
  int iVar34;
  uint uVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  undefined4 uVar38;
  ushort *puVar39;
  uint *puVar40;
  longlong lVar41;
  ulonglong uVar42;
  uint uVar43;
  int *piVar44;
  bool bVar45;
  short sVar48;
  short sVar49;
  short sVar50;
  short sVar51;
  short sVar52;
  short sVar53;
  short sVar54;
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  short sVar55;
  short sVar56;
  short sVar57;
  short sVar58;
  short sVar59;
  short sVar60;
  short sVar61;
  short sVar62;
  short sVar63;
  short sVar64;
  undefined1 local_1d8 [16];
  undefined1 local_1c8 [16];
  undefined8 local_1b8;
  longlong local_1b0;
  ulonglong local_1a0;
  ulonglong local_198;
  undefined1 (*local_190) [16];
  int local_188;
  int local_184;
  ulonglong local_180;
  ulonglong local_178;
  ulonglong local_170;
  int local_164;
  longlong local_160;
  undefined4 local_154;
  longlong *local_150;
  ulonglong local_148;
  ulonglong local_140;
  ulonglong local_138;
  uint local_12c;
  undefined4 local_128;
  int local_124;
  ulonglong local_120;
  longlong *local_118;
  ulonglong local_110;
  int local_104;
  longlong local_100;
  longlong *local_f8;
  char local_ee;
  char local_ed;
  uint local_ec;
  int local_e8;
  uint local_e4;
  ulonglong local_e0;
  uint local_d8;
  uint local_d4;
  undefined4 local_d0;
  int local_cc;
  longlong *local_c8;
  int local_c0;
  int local_bc;
  undefined **local_b8;
  ulonglong local_b0;
  byte local_a1;
  longlong *local_a0;
  
  local_bc = param_4;
  local_160 = param_3;
  if ((char)*(uint *)(param_2 + 6) < '\0') {
    plVar14 = param_2 + 2;
    do {
      local_100 = *plVar14;
      plVar14 = (longlong *)(local_100 + 0x28);
    } while ((*(uint *)(local_100 + 100) & 3) != 2);
    local_148 = (ulonglong)*(ushort *)(local_100 + 0x5e);
  }
  else {
    local_148 = 1;
    local_100 = 0;
  }
  local_a1 = param_9;
  plVar20 = (longlong *)*param_1;
  local_118 = plVar20;
  plVar14 = (longlong *)param_1[2];
  local_c8 = param_2;
  local_a0 = plVar14;
  local_b8 = param_1;
  if ((*(uint *)(param_2 + 6) & 0x800) != 0) {
    sVar48 = *(short *)((longlong)param_2 + 0x36);
    local_12c = (uint)param_9;
    local_120 = CONCAT44(local_120._4_4_,param_6 + 1);
    uVar18 = (uint7)(uint3)(param_6 + 1 >> 8);
    bVar19 = 1;
    uVar36 = 0;
    plVar20 = (longlong *)0x0;
    bVar45 = false;
LAB_1400ba850:
    local_d8 = (uint)plVar20;
    if (0 < sVar48) {
      local_d4 = (uint)CONCAT71(uVar18,~bVar19);
      uVar42 = 0;
      do {
        lVar30 = param_2[1];
        uVar43 = *(uint *)(lVar30 + 8 + uVar42 * 0x18) & 0xf;
        if (uVar43 == 0) goto LAB_1400ba870;
        if (uVar42 == (longlong)*(short *)((longlong)param_2 + 0x34)) goto LAB_1400ba870;
        lVar10 = lVar30 + uVar42 * 0x18;
        uVar33 = *(ushort *)(lVar10 + 0x12);
        if ((uVar33 & 0x60) != 0 && !bVar45) {
          uVar36 = (ulonglong)((int)uVar36 + 1);
          goto LAB_1400ba870;
        }
        if ((param_12 != 0) && ((uVar33 & 0x60) == 0)) {
          if (*(int *)(param_12 + uVar42 * 4) < 0) goto LAB_1400ba870;
        }
        if (uVar43 == 0xb) {
          uVar43 = 2;
        }
        if ((char)local_12c != '\v') {
          uVar43 = local_12c;
        }
        if (uVar43 == 5) {
          if ((bVar45) || (uVar43 = 5, *(short *)(lVar10 + 0x10) == 0)) {
            uVar43 = 2;
          }
        }
        else if (((byte)local_d4 & (uVar33 & 0x60) == 0) != 0) goto LAB_1400ba870;
        sVar49 = (short)uVar42;
        if ((-1 < sVar49) && ((*(uint *)(param_2 + 6) & 0x20) != 0)) {
          if (sVar49 == 0) {
            uVar35 = 0;
          }
          else {
            if (uVar42 < 4) {
              uVar21 = 0;
              uVar35 = 0;
            }
            else {
              if (uVar42 < 0x10) {
                uVar35 = 0;
                uVar37 = 0;
              }
              else {
                uVar21 = uVar42 & 0x7fffffffffff7ff0;
                puVar39 = (ushort *)(lVar30 + 0x17a);
                sVar49 = 0;
                sVar51 = 0;
                sVar50 = 0;
                sVar52 = 0;
                sVar53 = 0;
                sVar54 = 0;
                sVar55 = 0;
                sVar56 = 0;
                sVar57 = 0;
                sVar58 = 0;
                sVar59 = 0;
                sVar60 = 0;
                sVar61 = 0;
                sVar62 = 0;
                sVar64 = 0;
                sVar63 = 0;
                uVar37 = uVar21;
                do {
                  sVar57 = sVar57 + ((puVar39[-0xb4] ^ 0xffff) >> 5 & 1);
                  sVar58 = sVar58 + ((puVar39[-0xa8] ^ 0xffff) >> 5 & 1);
                  sVar59 = sVar59 + ((puVar39[-0x9c] ^ 0xffff) >> 5 & 1);
                  sVar60 = sVar60 + ((puVar39[-0x90] ^ 0xffff) >> 5 & 1);
                  sVar61 = sVar61 + ((puVar39[-0x84] ^ 0xffff) >> 5 & 1);
                  sVar62 = sVar62 + ((puVar39[-0x78] ^ 0xffff) >> 5 & 1);
                  sVar64 = sVar64 + ((puVar39[-0x6c] ^ 0xffff) >> 5 & 1);
                  sVar63 = sVar63 + ((puVar39[-0x60] ^ 0xffff) >> 5 & 1);
                  sVar49 = sVar49 + ((puVar39[-0x54] ^ 0xffff) >> 5 & 1);
                  sVar51 = sVar51 + ((puVar39[-0x48] ^ 0xffff) >> 5 & 1);
                  sVar50 = sVar50 + ((puVar39[-0x3c] ^ 0xffff) >> 5 & 1);
                  sVar52 = sVar52 + ((puVar39[-0x30] ^ 0xffff) >> 5 & 1);
                  sVar53 = sVar53 + ((puVar39[-0x24] ^ 0xffff) >> 5 & 1);
                  sVar54 = sVar54 + ((puVar39[-0x18] ^ 0xffff) >> 5 & 1);
                  sVar55 = sVar55 + ((puVar39[-0xc] ^ 0xffff) >> 5 & 1);
                  sVar56 = sVar56 + ((*puVar39 ^ 0xffff) >> 5 & 1);
                  puVar39 = puVar39 + 0xc0;
                  uVar37 = uVar37 - 0x10;
                } while (uVar37 != 0);
                sVar51 = sVar56 + sVar63 + sVar52 + sVar60 + sVar54 + sVar62 + sVar51 + sVar58;
                uVar35 = CONCAT22(sVar51,sVar51 + sVar55 + sVar64 + sVar50 + sVar59 +
                                                  sVar53 + sVar61 + sVar49 + sVar57);
                if (uVar42 == uVar21) goto LAB_1400bab8d;
                uVar37 = uVar21;
                if ((uVar42 & 0xc) == 0) goto LAB_1400bab59;
              }
              uVar21 = uVar42 & 0x7fffffffffff7ffc;
              puVar39 = (ushort *)(lVar30 + uVar37 * 0x18 + 0x5a);
              auVar46 = ZEXT416(uVar35 & 0xffff);
              do {
                auVar47._0_2_ = auVar46._0_2_ + ((puVar39[-0x24] ^ 0xffff) >> 5 & 1);
                auVar47._2_2_ = auVar46._2_2_ + ((puVar39[-0x18] ^ 0xffff) >> 5 & 1);
                auVar47._4_2_ = auVar46._4_2_ + ((puVar39[-0xc] ^ 0xffff) >> 5 & 1);
                auVar47._6_2_ = auVar46._6_2_ + ((*puVar39 ^ 0xffff) >> 5 & 1);
                auVar47._8_2_ = auVar46._8_2_;
                auVar47._10_2_ = auVar46._10_2_;
                auVar47._12_2_ = auVar46._12_2_;
                auVar47._14_2_ = auVar46._14_2_;
                uVar37 = uVar37 + 4;
                puVar39 = puVar39 + 0x30;
                auVar46 = auVar47;
              } while (uVar21 != uVar37);
              uVar35 = CONCAT22(auVar47._6_2_ + auVar47._2_2_,
                                auVar47._6_2_ + auVar47._2_2_ + auVar47._4_2_ + auVar47._0_2_);
              if (uVar42 == uVar21) goto LAB_1400bab8d;
            }
LAB_1400bab59:
            pbVar9 = (byte *)(lVar30 + uVar21 * 0x18 + 0x12);
            do {
              uVar35 = (uint)(ushort)((short)uVar35 + (ushort)((*pbVar9 & 0x20) == 0));
              uVar21 = uVar21 + 1;
              pbVar9 = pbVar9 + 0x18;
            } while (uVar42 != uVar21);
          }
LAB_1400bab8d:
          sVar49 = (short)uVar35;
          if ((*(byte *)(lVar30 + 0x12 + ((longlong)(uVar42 << 0x10) >> 0x10) * 0x18) & 0x20) != 0)
          {
            sVar49 = (short)((int)uVar42 - uVar35) + (short)param_2[7];
          }
        }
        iVar29 = sVar49 + (int)local_120;
        local_b0 = uVar36;
        switch(uVar43) {
        case 1:
        case 3:
          goto switchD_1400babdc_caseD_1;
        case 2:
          ppuVar11 = (undefined **)local_b8[0x14];
          if ((undefined **)local_b8[0x14] == (undefined **)0x0) {
            ppuVar11 = local_b8;
          }
          *(undefined1 *)((longlong)ppuVar11 + 0x21) = 1;
switchD_1400babdc_caseD_1:
          puVar12 = (undefined8 *)FUN_140011980();
          iVar34 = (int)local_a0[0x13];
          lVar30 = (longlong)iVar34;
          if (iVar34 < *(int *)((longlong)local_a0 + 0x9c)) {
            *(int *)(local_a0 + 0x13) = iVar34 + 1;
            lVar10 = local_a0[0x12];
            *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0x51300000044;
            *(uint *)(lVar10 + 8 + lVar30 * 0x18) = uVar43;
            *(int *)(lVar10 + 0xc + lVar30 * 0x18) = iVar29;
            *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)local_a0,0x44,0x513,uVar43,iVar29);
          }
          lVar30 = *local_a0;
          if (*(char *)(lVar30 + 99) == '\0') {
            lVar30 = local_a0[0x12];
            lVar10 = local_a0[0x13];
            *(undefined1 *)(lVar30 + -0x17 + (longlong)(int)lVar10 * 0x18) = 0xf9;
            *(undefined8 **)(lVar30 + -8 + (longlong)(int)lVar10 * 0x18) = puVar12;
          }
          else if (puVar12 != (undefined8 *)0x0) {
            if (*(longlong *)(lVar30 + 0x300) == 0) {
              if (puVar12 < *(undefined8 **)(lVar30 + 0x1f0)) {
                if (puVar12 < *(undefined8 **)(lVar30 + 0x1e0)) {
                  if (puVar12 < *(undefined8 **)(lVar30 + 0x1e8)) goto LAB_1400bae9b;
                  *puVar12 = *(undefined8 *)(lVar30 + 0x1c8);
                  *(undefined8 **)(lVar30 + 0x1c8) = puVar12;
                }
                else {
                  *puVar12 = *(undefined8 *)(lVar30 + 0x1d8);
                  *(undefined8 **)(lVar30 + 0x1d8) = puVar12;
                }
              }
              else {
LAB_1400bae9b:
                if (DAT_14011ca28 != 0) {
                  iVar29 = (*DAT_14011ca60)(puVar12);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar29;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar12);
              }
            }
            else {
              FUN_14001cf80(lVar30,(ulonglong)puVar12);
            }
          }
          if (0 < (longlong)(int)local_a0[0x13]) {
            *(undefined2 *)(local_a0[0x12] + -0x16 + (longlong)(int)local_a0[0x13] * 0x18) = 1;
          }
          plVar14 = local_a0;
          uVar36 = local_b0;
          param_2 = local_c8;
          break;
        default:
          iVar34 = (int)plVar14[0x13];
          lVar30 = (longlong)iVar34;
          if (iVar34 < *(int *)((longlong)plVar14 + 0x9c)) {
            *(int *)(plVar14 + 0x13) = iVar34 + 1;
            lVar10 = plVar14[0x12];
            *(undefined4 *)(lVar10 + lVar30 * 0x18) = 0x32;
            *(int *)(lVar10 + 4 + lVar30 * 0x18) = iVar29;
            *(uint *)(lVar10 + 8 + lVar30 * 0x18) = param_10;
            *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
            *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar14,0x32,iVar29,param_10,0);
            plVar14 = local_a0;
          }
          uVar36 = local_b0;
          break;
        case 5:
          iVar34 = (int)plVar14[0x13];
          if (iVar34 < *(int *)((longlong)plVar14 + 0x9c)) {
            lVar16 = (longlong)iVar34;
            *(int *)(plVar14 + 0x13) = iVar34 + 1;
            lVar30 = plVar14[0x12];
            *(undefined4 *)(lVar30 + lVar16 * 0x18) = 0x33;
            *(int *)(lVar30 + 4 + lVar16 * 0x18) = iVar29;
            *(undefined1 (*) [16])(lVar30 + 8 + lVar16 * 0x18) = (undefined1  [16])0x0;
          }
          else {
            iVar34 = FUN_1400535b0((longlong)plVar14,0x33,iVar29,0,0);
          }
          uVar33 = *(ushort *)(lVar10 + 0x10);
          if ((((uVar33 == 0) || (*(char *)((longlong)local_c8 + 0x3f) != '\0')) ||
              (piVar4 = (int *)local_c8[10], piVar4 == (int *)0x0)) || (*piVar4 < (int)(uint)uVar33)
             ) {
            pcVar25 = (char *)0x0;
          }
          else {
            pcVar25 = *(char **)(piVar4 + (ulonglong)uVar33 * 8 + -6);
          }
          FUN_14007ab60((longlong *)local_b8,pcVar25,iVar29);
          puVar22 = &DAT_14011eb68;
          if (*(char *)(*local_a0 + 99) == '\0') {
            iVar29 = (int)local_a0[0x13] + -1;
            if (-1 < iVar34) {
              iVar29 = iVar34;
            }
            puVar22 = (undefined1 *)((longlong)iVar29 * 0x18 + local_a0[0x12]);
          }
          local_d8 = local_d8 + 1;
          *(int *)(puVar22 + 8) = (int)local_a0[0x13];
          plVar14 = local_a0;
          uVar36 = local_b0;
          param_2 = local_c8;
        }
LAB_1400ba870:
        uVar42 = uVar42 + 1;
      } while (uVar42 != (longlong)sVar48);
    }
    plVar20 = (longlong *)(ulonglong)local_d8;
    if (!bVar45 && ((int)uVar36 != 0 || local_d8 != 0)) {
      bVar45 = true;
      bVar19 = 0;
      uVar18 = 0;
      if (0 < (int)local_d8) {
        bVar19 = 0;
        uVar18 = 0;
        if ((*(byte *)(param_2 + 6) & 0x60) != 0) {
          FUN_1400b9bf0((longlong *)local_b8,(int)local_120,(longlong)param_2);
          plVar20 = (longlong *)(ulonglong)local_d8;
          bVar19 = 0;
          uVar18 = 0;
          plVar14 = local_a0;
        }
      }
      goto LAB_1400ba850;
    }
  }
  piVar4 = (int *)param_2[4];
  if ((piVar4 == (int *)0x0) || ((*(byte *)((longlong)local_118 + 0x31) & 2) != 0)) {
    uVar38 = 0;
  }
  else {
    plVar20 = (longlong *)(ulonglong)param_6;
    *(uint *)(local_b8 + 8) = ~param_6;
    if (*piVar4 < 1) {
      uVar38 = 0;
    }
    else {
      local_d8 = param_6 + 1;
      if (param_9 == 0xb) {
        param_9 = 2;
      }
      uVar42 = (ulonglong)param_9;
      piVar44 = piVar4 + 4;
      lVar30 = 0;
      uVar36 = 0;
      do {
        pcVar25 = *(char **)(piVar44 + -2);
        if (param_12 == 0) {
LAB_1400ba51a:
          if ((char)uVar36 == '\0') {
            FUN_140082060(plVar14,(longlong)param_2,local_d8);
          }
          plVar14 = local_118;
          local_b0 = (ulonglong)*(uint *)((longlong)local_b8 + 0x44);
          uVar43 = *(uint *)((longlong)local_b8 + 0x44) - 1;
          *(uint *)((longlong)local_b8 + 0x44) = uVar43;
          if (pcVar25 == (char *)0x0) {
            pbVar9 = (byte *)0x0;
            cVar1 = *(char *)((longlong)local_118 + 99);
          }
          else {
            uVar36 = 0;
            pbVar9 = (byte *)FUN_14007fd20((longlong)local_118,pcVar25,0,(undefined8 *)0x0);
            cVar1 = *(char *)((longlong)plVar14 + 99);
          }
          if (cVar1 == '\0') {
            uVar36 = 0;
            FUN_140080340((ulonglong *)local_b8,pbVar9,(ulonglong)uVar43,0x10);
          }
          if (pbVar9 != (byte *)0x0) {
            FUN_14004fd70((longlong)local_118,(char *)pbVar9);
          }
          param_2 = local_c8;
          if ((int)uVar42 == 4) {
            iVar29 = (int)local_a0[0x13];
            lVar10 = (longlong)iVar29;
            if (iVar29 < *(int *)((longlong)local_a0 + 0x9c)) {
              *(int *)(local_a0 + 0x13) = iVar29 + 1;
              lVar16 = local_a0[0x12];
              *(undefined8 *)(lVar16 + lVar10 * 0x18) = 0xb;
              *(uint *)(lVar16 + 8 + lVar10 * 0x18) = param_10;
              *(undefined4 *)(lVar16 + 0xc + lVar10 * 0x18) = 0;
              *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
              uVar42 = 4;
            }
            else {
              uVar36 = (ulonglong)param_10;
              FUN_1400535b0((longlong)local_a0,0xb,0,param_10,0);
              uVar42 = 4;
            }
          }
          else {
            plVar14 = *(longlong **)piVar44;
            if ((int)uVar42 == 5) {
              uVar42 = 2;
            }
            plVar20 = (longlong *)local_b8[2];
            iVar29 = (int)uVar42;
            if (plVar20 == (longlong *)0x0) {
              if ((local_b8[0x14] == (undefined *)0x0) && (((*local_b8)[0x5c] & 8) == 0)) {
                *(undefined1 *)((longlong)local_b8 + 0x23) = 1;
              }
              plVar20 = FUN_1400119b0((longlong *)local_b8);
            }
            if (iVar29 == 2) {
              ppuVar11 = (undefined **)local_b8[0x14];
              if ((undefined **)local_b8[0x14] == (undefined **)0x0) {
                ppuVar11 = local_b8;
              }
              *(undefined1 *)((longlong)ppuVar11 + 0x21) = 1;
            }
            iVar34 = (int)plVar20[0x13];
            if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
              lVar16 = (longlong)iVar34;
              *(int *)(plVar20 + 0x13) = iVar34 + 1;
              lVar10 = plVar20[0x12];
              *(undefined8 *)(lVar10 + lVar16 * 0x18) = 0x11300000045;
              *(int *)(lVar10 + 8 + lVar16 * 0x18) = iVar29;
              *(undefined4 *)(lVar10 + 0xc + lVar16 * 0x18) = 0;
              *(undefined8 *)(lVar10 + 0x10 + lVar16 * 0x18) = 0;
            }
            else {
              uVar36 = uVar42;
              iVar34 = FUN_1400535b0((longlong)plVar20,0x45,0x113,iVar29,0);
            }
            if (*(char *)(*plVar20 + 99) == '\0') {
              if (iVar34 < 0) {
                iVar34 = (int)plVar20[0x13] + -1;
              }
              uVar36 = 0;
              FUN_1400537b0(plVar20,(longlong)iVar34 * 0x18 + plVar20[0x12],plVar14,0);
            }
            if (0 < (longlong)(int)plVar20[0x13]) {
              *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)(int)plVar20[0x13] * 0x18) = 3;
            }
            param_2 = local_c8;
          }
          plVar20 = (longlong *)local_a0[3];
          if (*(int *)((longlong)plVar20 + 0x44) + (int)plVar20[9] < 0) {
            FUN_14007fcb0(plVar20,(longlong)local_a0,-(int)local_b0);
          }
          else {
            plVar20 = (longlong *)plVar20[10];
            *(int *)((longlong)plVar20 + (longlong)-(int)local_b0 * 4) = (int)local_a0[0x13];
          }
          uVar36 = CONCAT71((int7)(uVar36 >> 8),1);
          plVar14 = local_a0;
        }
        else {
          local_1c8 = (undefined1  [16])0x0;
          local_1b8 = 0;
          local_1d8 = ZEXT816(0x1400bdca0) << 0x40;
          local_1b0 = param_12;
          if (pcVar25 == (char *)0x0) {
            uVar43 = 0;
          }
          else {
            uVar36 = uVar36 & 0xffffffff;
            FUN_14007c080((longlong)local_1d8,(longlong)pcVar25);
            uVar43 = (uint)local_1b8._4_2_;
            plVar14 = local_a0;
          }
          uVar35 = uVar43 & 0xfffffffd;
          if (param_8 != '\0') {
            uVar35 = uVar43;
          }
          plVar20 = (longlong *)(ulonglong)uVar35;
          if ((short)uVar35 != 0) goto LAB_1400ba51a;
        }
        uVar38 = (undefined4)uVar36;
        lVar30 = lVar30 + 1;
        piVar44 = piVar44 + 8;
      } while (lVar30 < *piVar4);
    }
    *(undefined4 *)(local_b8 + 8) = 0;
  }
  lVar30 = param_2[2];
  local_1d8._0_8_ = lVar30;
  local_128 = (int)CONCAT71((int7)((ulonglong)plVar20 >> 8),1);
  if (param_13 == (longlong *)0x0) {
    pauVar13 = (undefined1 (*) [16])0x0;
    param_13 = (longlong *)0x0;
  }
  else if (*param_13 == 0) {
    pauVar13 = (undefined1 (*) [16])0x0;
    bVar45 = (char)param_13[5] != '\0';
    if (!bVar45) {
      param_13 = (longlong *)0x0;
    }
    local_a1 = bVar45 * '\x02' | 4;
  }
  else {
    pauVar13 = (undefined1 (*) [16])0x0;
    if (lVar30 != 0) {
      uVar36 = 0;
      lVar10 = 0;
      do {
        lVar16 = lVar10;
        lVar30 = *(longlong *)(lVar30 + 0x28);
        uVar43 = (int)pauVar13 + 1;
        pauVar13 = (undefined1 (*) [16])(ulonglong)uVar43;
        uVar36 = uVar36 + 0x12;
        lVar10 = lVar16 + 0x10;
      } while (lVar30 != 0);
      local_1d8._0_4_ = uVar43;
      if (local_118 == (longlong *)0x0) {
        pauVar13 = (undefined1 (*) [16])FUN_140002c10(uVar36);
      }
      else {
        pauVar13 = (undefined1 (*) [16])FUN_14001cfd0((longlong)local_118,uVar36);
      }
      if (pauVar13 == (undefined1 (*) [16])0x0) {
        return;
      }
      iVar29 = 0;
      FUN_1400d1de0(pauVar13,0,uVar36);
      param_13[6] = (longlong)pauVar13;
      plVar14 = param_13;
      do {
        if (*plVar14 == 0) break;
        lVar30 = plVar14[7];
        if (lVar30 != 0) {
          lVar10 = param_2[2];
          uVar43 = 0;
          if ((lVar10 != 0) && (lVar10 != lVar30)) {
            uVar43 = 0;
            do {
              uVar43 = uVar43 + 1;
              lVar10 = *(longlong *)(lVar10 + 0x28);
              if (lVar10 == 0) break;
            } while (lVar10 != lVar30);
          }
          if (pauVar13[1][(ulonglong)uVar43 + lVar16] == '\0') {
            pauVar13[1][(ulonglong)uVar43 + lVar16] = 1;
            *(longlong *)pauVar13[iVar29] = lVar10;
            *(uint *)(pauVar13[iVar29] + 8) = uVar43;
            iVar29 = iVar29 + 1;
          }
        }
        plVar14 = (longlong *)plVar14[4];
      } while (plVar14 != (longlong *)0x0);
      lVar30 = param_2[2];
      if (lVar30 != 0) {
        lVar10 = 0;
        do {
          if (pauVar13[1][lVar10 + lVar16] == '\0') {
            *(longlong *)pauVar13[iVar29] = lVar30;
            *(int *)(pauVar13[iVar29] + 8) = (int)lVar10;
            iVar29 = iVar29 + 1;
          }
          lVar10 = lVar10 + 1;
          lVar30 = *(longlong *)(lVar30 + 0x28);
        } while (lVar30 != 0);
      }
      local_128 = 0;
    }
  }
  ppuVar11 = local_b8;
  if ((local_118[6] & 0x6000U) == 0) {
    local_e0 = 0;
    local_f8 = (longlong *)0x0;
LAB_1400bb194:
    local_e0 = 0;
    local_f8 = (longlong *)0x0;
    iVar29 = 0;
  }
  else {
    if ((local_118[6] & 0x2000U) == 0) {
      if (((*local_b8)[0x31] & 0x40) == 0) {
        local_f8 = (longlong *)0x0;
        local_e0 = 0;
        goto LAB_1400bb194;
      }
      if (*(char *)((longlong)param_2 + 0x3f) != '\0') goto LAB_1400bb26c;
      pbVar9 = (byte *)*param_2;
      lVar30 = param_2[0xc];
      puVar40 = (uint *)(lVar30 + 0x50);
      if (*(longlong *)(lVar30 + 0x60) == 0) {
        puVar28 = (uint *)(lVar30 + 0x54);
      }
      else {
        bVar19 = *pbVar9;
        if (bVar19 == 0) {
          uVar43 = 0;
        }
        else {
          uVar43 = 0;
          pbVar27 = pbVar9;
          do {
            pbVar27 = pbVar27 + 1;
            uVar43 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar43) * -0x61c8864f;
            bVar19 = *pbVar27;
          } while (bVar19 != 0);
        }
        puVar40 = (uint *)(*(longlong *)(lVar30 + 0x60) +
                          ((ulonglong)uVar43 % (ulonglong)*puVar40) * 0x10);
        puVar28 = puVar40;
      }
      uVar43 = *puVar28;
      puVar28 = (uint *)&DAT_14011eb38;
      if (uVar43 != 0) {
        puVar40 = puVar40 + 2;
LAB_1400bb32a:
        puVar40 = *(uint **)puVar40;
        uVar43 = uVar43 - 1;
        lVar30 = 0;
        do {
          bVar19 = *(byte *)(*(longlong *)(puVar40 + 6) + lVar30);
          if (bVar19 == pbVar9[lVar30]) {
            puVar28 = puVar40;
            if ((ulonglong)bVar19 == 0) break;
          }
          else if ((&DAT_1400fd2b0)[bVar19] != (&DAT_1400fd2b0)[pbVar9[lVar30]]) goto LAB_1400bb36f;
          lVar30 = lVar30 + 1;
        } while( true );
      }
LAB_1400bb40c:
      if (*(longlong *)(puVar28 + 4) == 0) {
        local_e0 = 0;
        local_f8 = (longlong *)0x0;
        iVar29 = 0;
        if (param_2[9] == 0) goto LAB_1400bb4cf;
      }
      else {
        local_f8 = (longlong *)0x0;
      }
    }
    else {
      local_e0 = 0;
      local_f8 = (longlong *)FUN_1400b0210((longlong *)local_b8,param_2,0x7f,(int *)0x0,(uint *)0x0)
      ;
      if (local_f8 == (longlong *)0x0) {
        if (((*ppuVar11)[0x31] & 0x40) == 0) {
          local_f8 = (longlong *)0x0;
        }
        else {
          if (*(char *)((longlong)param_2 + 0x3f) == '\0') {
            pbVar9 = (byte *)*param_2;
            lVar30 = param_2[0xc];
            puVar40 = (uint *)(lVar30 + 0x50);
            if (*(longlong *)(lVar30 + 0x60) == 0) {
              puVar28 = (uint *)(lVar30 + 0x54);
            }
            else {
              bVar19 = *pbVar9;
              if (bVar19 == 0) {
                uVar43 = 0;
              }
              else {
                uVar43 = 0;
                pbVar27 = pbVar9;
                do {
                  pbVar27 = pbVar27 + 1;
                  uVar43 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar43) * -0x61c8864f;
                  bVar19 = *pbVar27;
                } while (bVar19 != 0);
              }
              puVar40 = (uint *)(*(longlong *)(lVar30 + 0x60) +
                                ((ulonglong)uVar43 % (ulonglong)*puVar40) * 0x10);
              puVar28 = puVar40;
            }
            uVar43 = *puVar28;
            puVar28 = (uint *)&DAT_14011eb38;
            if (uVar43 != 0) {
              puVar40 = puVar40 + 2;
LAB_1400bb3b2:
              puVar40 = *(uint **)puVar40;
              uVar43 = uVar43 - 1;
              lVar30 = 0;
              do {
                bVar19 = *(byte *)(*(longlong *)(puVar40 + 6) + lVar30);
                if (bVar19 == pbVar9[lVar30]) {
                  puVar28 = puVar40;
                  if ((ulonglong)bVar19 == 0) break;
                }
                else {
                  ppuVar11 = local_b8;
                  if ((&DAT_1400fd2b0)[bVar19] != (&DAT_1400fd2b0)[pbVar9[lVar30]])
                  goto LAB_1400bb3fc;
                }
                lVar30 = lVar30 + 1;
              } while( true );
            }
            goto LAB_1400bb40c;
          }
LAB_1400bb26c:
          local_f8 = (longlong *)0x0;
          local_e0 = 0;
        }
        local_f8 = (longlong *)0x0;
        iVar29 = 0;
        goto LAB_1400bb4cf;
      }
    }
    iVar29 = *(int *)(ppuVar11 + 7) + 1;
    *(int *)(ppuVar11 + 7) = iVar29;
    iVar34 = (int)local_a0[0x13];
    lVar30 = (longlong)iVar34;
    if (iVar34 < *(int *)((longlong)local_a0 + 0x9c)) {
      *(int *)(local_a0 + 0x13) = iVar34 + 1;
      lVar10 = local_a0[0x12];
      *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0x46;
      *(int *)(lVar10 + 8 + lVar30 * 0x18) = iVar29;
      *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
      *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_a0,0x46,0,iVar29,0);
    }
    uVar43 = *(int *)((longlong)ppuVar11 + 0x44) - 1;
    local_e0 = (ulonglong)uVar43;
    *(uint *)((longlong)ppuVar11 + 0x44) = uVar43;
  }
LAB_1400bb4cf:
  local_c0 = iVar29;
  local_150 = param_13;
  local_190 = pauVar13;
  local_154 = uVar38;
  if (local_100 == 0 && param_8 != '\0') {
    iVar34 = *(int *)((longlong)ppuVar11 + 0x44);
    iVar29 = iVar34 + -1;
    *(int *)((longlong)ppuVar11 + 0x44) = iVar29;
    uVar43 = (uint)local_a1;
    if (local_a1 == 0xb) {
      uVar43 = 2;
      if (*(byte *)((longlong)param_2 + 0x3e) != 0xb) {
        uVar43 = (uint)*(byte *)((longlong)param_2 + 0x3e);
      }
    }
    local_140 = 0;
    plVar14 = param_13;
    if (param_13 == (longlong *)0x0) {
      plVar14 = (longlong *)0x0;
joined_r0x0001400bb614:
      uVar36 = 0;
    }
    else {
      do {
        if ((*plVar14 == 0) || (plVar14[7] == 0)) {
          uVar43 = (uint)((char)plVar14[5] != '\0') * 2 + 4;
          if (plVar14 != param_13) goto LAB_1400bb5c1;
          goto joined_r0x0001400bb614;
        }
        plVar14 = (longlong *)plVar14[4];
      } while (plVar14 != (longlong *)0x0);
      plVar14 = (longlong *)0x0;
      if (param_13 == (longlong *)0x0) goto joined_r0x0001400bb614;
LAB_1400bb5c1:
      uVar35 = *(uint *)(local_a0 + 0x13);
      if ((int)uVar35 < *(int *)((longlong)local_a0 + 0x9c)) {
        lVar10 = (longlong)(int)uVar35;
        *(uint *)(local_a0 + 0x13) = uVar35 + 1;
        lVar30 = local_a0[0x12];
        *(undefined1 *)(lVar30 + lVar10 * 0x18) = 0xb;
        *(undefined1 (*) [16])(lVar30 + 1 + lVar10 * 0x18) = (undefined1  [16])0x0;
        *(undefined8 *)(lVar30 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        uVar35 = FUN_1400535b0((longlong)local_a0,0xb,0,0,0);
      }
      uVar36 = (ulonglong)uVar35;
    }
    if (((uVar43 == 5) && (local_a1 != 5)) && (local_c8[2] != 0)) {
      iVar8 = (int)local_a0[0x13];
      lVar30 = (longlong)iVar8;
      if (iVar8 < *(int *)((longlong)local_a0 + 0x9c)) {
        local_140 = (ulonglong)(iVar8 + 1U);
        *(uint *)(local_a0 + 0x13) = iVar8 + 1U;
        lVar10 = local_a0[0x12];
        *(undefined1 *)(lVar10 + lVar30 * 0x18) = 0xb;
        *(undefined1 (*) [16])(lVar10 + 1 + lVar30 * 0x18) = (undefined1  [16])0x0;
        *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        iVar8 = FUN_1400535b0((longlong)local_a0,0xb,0,0,0);
        local_140 = (ulonglong)(iVar8 + 1);
      }
    }
    iVar8 = (int)local_a0[0x13];
    if (param_7 != 0) {
      if (iVar8 < *(int *)((longlong)local_a0 + 0x9c)) {
        lVar10 = (longlong)iVar8;
        *(int *)(local_a0 + 0x13) = iVar8 + 1;
        lVar30 = local_a0[0x12];
        *(undefined4 *)(lVar30 + lVar10 * 0x18) = 0x35;
        *(uint *)(lVar30 + 4 + lVar10 * 0x18) = param_6;
        *(int *)(lVar30 + 8 + lVar10 * 0x18) = iVar29;
        *(int *)(lVar30 + 0xc + lVar10 * 0x18) = param_7;
        *(undefined8 *)(lVar30 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)local_a0,0x35,param_6,iVar29,param_7);
      }
      iVar8 = (int)local_a0[0x13];
      if (0 < (longlong)iVar8) {
        *(undefined2 *)(local_a0[0x12] + -0x16 + (longlong)iVar8 * 0x18) = 0x90;
      }
    }
    local_178 = uVar36;
    if (iVar8 < *(int *)((longlong)local_a0 + 0x9c)) {
      *(int *)(local_a0 + 0x13) = iVar8 + 1;
      lVar30 = local_a0[0x12];
      lVar10 = (longlong)iVar8;
      *(undefined4 *)(lVar30 + lVar10 * 0x18) = 0x21;
      *(int *)(lVar30 + 4 + lVar10 * 0x18) = local_bc;
      *(int *)(lVar30 + 8 + lVar10 * 0x18) = iVar29;
      *(uint *)(lVar30 + 0xc + lVar10 * 0x18) = param_6;
      *(undefined8 *)(lVar30 + 0x10 + lVar10 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)local_a0,0x21,local_bc,iVar29,param_6);
    }
    param_2 = local_c8;
    plVar20 = local_150;
    pauVar13 = local_190;
    switch(uVar43) {
    case 5:
      if (local_c0 == 0) {
        local_d0 = 1;
        local_cc = 0;
        if (local_c8[2] != 0) {
          ppuVar17 = (undefined **)ppuVar11[0x14];
          if ((undefined **)ppuVar11[0x14] == (undefined **)0x0) {
            ppuVar17 = ppuVar11;
          }
          *(undefined1 *)(ppuVar17 + 4) = 1;
          FUN_1400b3210((ulonglong *)ppuVar11,(longlong)local_c8,local_bc,param_5,(int *)0x0,-1);
        }
      }
      else {
        ppuVar17 = (undefined **)ppuVar11[0x14];
        if ((undefined **)ppuVar11[0x14] == (undefined **)0x0) {
          ppuVar17 = ppuVar11;
        }
        *(undefined1 *)(ppuVar17 + 4) = 1;
        FUN_1400b10f0(ppuVar11,local_c8,local_f8,local_bc,param_5,param_6,1,0,5,'\x01',-1);
        iVar29 = (int)local_a0[0x13];
        lVar30 = (longlong)iVar29;
        if (iVar29 < *(int *)((longlong)local_a0 + 0x9c)) {
          *(int *)(local_a0 + 0x13) = iVar29 + 1;
          lVar10 = local_a0[0x12];
          *(undefined4 *)(lVar10 + lVar30 * 0x18) = 0x54;
          *(int *)(lVar10 + 4 + lVar30 * 0x18) = local_c0;
          *(undefined8 *)(lVar10 + 8 + lVar30 * 0x18) = 1;
          *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
          local_cc = 1;
          local_d0 = 1;
        }
        else {
          local_cc = 1;
          FUN_1400535b0((longlong)local_a0,0x54,local_c0,1,0);
          local_d0 = 1;
        }
      }
      break;
    case 6:
      FUN_1400bde00((longlong *)ppuVar11,local_150,(longlong)local_c8,0,local_bc);
    case 4:
      iVar29 = (int)local_a0[0x13];
      lVar30 = (longlong)iVar29;
      if (iVar29 < *(int *)((longlong)local_a0 + 0x9c)) {
        *(int *)(local_a0 + 0x13) = iVar29 + 1;
        lVar10 = local_a0[0x12];
        *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0xb;
        *(uint *)(lVar10 + 8 + lVar30 * 0x18) = param_10;
        *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
        local_cc = 0;
      }
      else {
        local_cc = 0;
        FUN_1400535b0((longlong)local_a0,0xb,0,param_10,0);
      }
      local_d0 = 0;
      param_2 = local_c8;
      break;
    default:
      uVar43 = 2;
    case 1:
    case 2:
    case 3:
      FUN_1400bdd00((longlong *)ppuVar11,uVar43,(longlong)local_c8);
      local_cc = 0;
      local_d0 = 0;
    }
    plVar5 = (longlong *)local_a0[3];
    iVar34 = -iVar34;
    if (*(int *)((longlong)plVar5 + 0x44) + (int)plVar5[9] < 0) {
      FUN_14007fcb0(plVar5,(longlong)local_a0,iVar34);
    }
    else {
      *(int *)(plVar5[10] + (longlong)iVar34 * 4) = (int)local_a0[0x13];
    }
    if ((plVar20 == (longlong *)0x0) || (plVar14 == plVar20)) {
      local_104 = 0;
      if ((int)local_140 == 0) {
        local_184 = 0;
        local_140 = 0;
      }
      else {
        local_184 = (int)local_a0[0x13];
        if (local_184 < *(int *)((longlong)local_a0 + 0x9c)) {
          lVar10 = (longlong)local_184;
          *(int *)(local_a0 + 0x13) = local_184 + 1;
          lVar30 = local_a0[0x12];
          *(undefined1 *)(lVar30 + lVar10 * 0x18) = 0xb;
          *(undefined1 (*) [16])(lVar30 + 1 + lVar10 * 0x18) = (undefined1  [16])0x0;
          *(undefined8 *)(lVar30 + 0x10 + lVar10 * 0x18) = 0;
        }
        else {
          local_184 = FUN_1400535b0((longlong)local_a0,0xb,0,0,0);
        }
        if (*(char *)(*local_a0 + 99) == '\0') {
          iVar29 = (int)local_140;
          if ((int)local_140 < 1) {
            iVar29 = (int)local_a0[0x13];
          }
          puVar22 = (undefined1 *)(local_a0[0x12] + (longlong)iVar29 * 0x18 + -0x18);
        }
        else {
          puVar22 = &DAT_14011eb68;
        }
        *(int *)(puVar22 + 8) = (int)local_a0[0x13];
      }
    }
    else {
      local_104 = (int)local_a0[0x13];
      if (local_104 < *(int *)((longlong)local_a0 + 0x9c)) {
        lVar10 = (longlong)local_104;
        *(int *)(local_a0 + 0x13) = local_104 + 1;
        lVar30 = local_a0[0x12];
        *(undefined1 *)(lVar30 + lVar10 * 0x18) = 0xb;
        *(undefined1 (*) [16])(lVar30 + 1 + lVar10 * 0x18) = (undefined1  [16])0x0;
        *(undefined8 *)(lVar30 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        local_104 = FUN_1400535b0((longlong)local_a0,0xb,0,0,0);
      }
      local_184 = 0;
    }
  }
  else {
    local_cc = 0;
    local_184 = 0;
    local_140 = 0;
    local_178 = 0;
    local_104 = 0;
    plVar14 = (longlong *)0x0;
    local_d0 = 0;
  }
  uVar36 = 0;
  if ((char)local_128 == '\0') {
    uVar36 = (ulonglong)*(uint *)(*pauVar13 + 8);
  }
  else {
    pauVar13 = &local_1d8;
  }
  lVar30 = *(longlong *)*pauVar13;
  local_e4 = (uint)local_e0;
  plVar20 = local_a0;
  if (lVar30 != 0) {
    local_12c = param_6 + 1;
    local_d8 = ~param_6;
    local_188 = param_7 + 1;
    local_ed = local_f8 != (longlong *)0x0 && param_7 != 0;
    local_164 = (int)local_178 + 1;
    local_1a0 = 0;
    local_ee = param_8 != '\0' || param_7 == 0;
LAB_1400bbc38:
    iVar29 = (int)uVar36;
    lVar10 = (longlong)iVar29;
    local_120 = uVar36;
    if (*(int *)(local_160 + lVar10 * 4) != 0) {
      if (local_150 != (longlong *)0x0) {
        plVar14 = local_150;
        do {
          if ((*plVar14 == 0) || (plVar14[7] == lVar30)) goto LAB_1400bbc79;
          plVar14 = (longlong *)plVar14[4];
        } while (plVar14 != (longlong *)0x0);
        plVar14 = (longlong *)0x0;
LAB_1400bbc79:
        if (((int)local_178 != 0) && (plVar14 == local_150)) {
          puVar22 = &DAT_14011eb68;
          if (*(char *)(*plVar20 + 99) == '\0') {
            iVar29 = (int)plVar20[0x13] + -1;
            if (-1 < (int)local_178) {
              iVar29 = (int)local_178;
            }
            puVar22 = (undefined1 *)((longlong)iVar29 * 0x18 + plVar20[0x12]);
          }
          *(int *)(puVar22 + 8) = (int)plVar20[0x13];
        }
      }
      local_138 = (ulonglong)*(uint *)((longlong)ppuVar11 + 0x44);
      local_d4 = *(uint *)((longlong)ppuVar11 + 0x44) - 1;
      *(uint *)((longlong)ppuVar11 + 0x44) = local_d4;
      if ((char)local_154 == '\0') {
        uVar15 = FUN_140082060(plVar20,(longlong)param_2,local_12c);
        local_154 = (undefined4)CONCAT71((int7)((ulonglong)uVar15 >> 8),1);
        lVar16 = *(longlong *)(lVar30 + 0x48);
        plVar20 = local_a0;
      }
      else {
        lVar16 = *(longlong *)(lVar30 + 0x48);
      }
      if (lVar16 != 0) {
        uVar38 = *(undefined4 *)(local_160 + lVar10 * 4);
        iVar29 = (int)plVar20[0x13];
        lVar16 = (longlong)iVar29;
        if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
          *(int *)(plVar20 + 0x13) = iVar29 + 1;
          lVar26 = plVar20[0x12];
          *(undefined8 *)(lVar26 + lVar16 * 0x18) = 0x49;
          *(undefined4 *)(lVar26 + 8 + lVar16 * 0x18) = uVar38;
          *(undefined4 *)(lVar26 + 0xc + lVar16 * 0x18) = 0;
          *(undefined8 *)(lVar26 + 0x10 + lVar16 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar20,0x49,0,uVar38,0);
        }
        *(uint *)(ppuVar11 + 8) = local_d8;
        puVar6 = *ppuVar11;
        if (*(char **)(lVar30 + 0x48) == (char *)0x0) {
          pbVar9 = (byte *)0x0;
          cVar1 = puVar6[99];
        }
        else {
          pbVar9 = (byte *)FUN_14007fd20((longlong)puVar6,*(char **)(lVar30 + 0x48),0,
                                         (undefined8 *)0x0);
          cVar1 = puVar6[99];
        }
        if (cVar1 == '\0') {
          FUN_14007a650((ulonglong *)ppuVar11,pbVar9,(ulonglong)local_d4,0x10);
        }
        if (pbVar9 != (byte *)0x0) {
          FUN_14004fd70((longlong)puVar6,(char *)pbVar9);
        }
        *(undefined4 *)(ppuVar11 + 8) = 0;
        plVar20 = local_a0;
        param_2 = local_c8;
      }
      uVar43 = *(uint *)(local_160 + lVar10 * 4);
      local_198 = (ulonglong)uVar43;
      uVar35 = uVar43 + 1;
      local_b0 = (ulonglong)uVar35;
      if (*(short *)(lVar30 + 0x60) == 0) {
        uVar36 = 0;
      }
      else {
        uVar42 = 0;
        do {
          ppuVar11 = local_b8;
          uVar33 = *(ushort *)(*(longlong *)(lVar30 + 8) + uVar42 * 2);
          iVar29 = (int)uVar42;
          if (uVar33 == 0xffff) {
LAB_1400bbea5:
            iVar34 = (int)plVar20[0x13];
            lVar16 = (longlong)iVar34;
            if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
              *(int *)(plVar20 + 0x13) = iVar34 + 1;
              lVar26 = plVar20[0x12];
              *(undefined4 *)(lVar26 + lVar16 * 0x18) = 0x50;
              *(uint *)(lVar26 + 4 + lVar16 * 0x18) = param_6;
LAB_1400bc22a:
              *(uint *)(lVar26 + 8 + lVar16 * 0x18) = iVar29 + uVar35;
              *(undefined4 *)(lVar26 + 0xc + lVar16 * 0x18) = 0;
              *(undefined8 *)(lVar26 + 0x10 + lVar16 * 0x18) = 0;
            }
            else {
              uVar23 = 0x50;
              uVar43 = param_6;
LAB_1400bc255:
              FUN_1400535b0((longlong)plVar20,uVar23,uVar43,iVar29 + uVar35,0);
              plVar20 = local_a0;
            }
          }
          else {
            if (uVar33 != 0xfffe) {
              if (uVar33 == *(ushort *)((longlong)param_2 + 0x34)) goto LAB_1400bbea5;
              uVar31 = uVar33;
              if ((-1 < (short)uVar33) && ((*(uint *)(param_2 + 6) & 0x20) != 0)) {
                lVar16 = param_2[1];
                if (uVar33 == 0) {
                  lVar26 = 0;
                  uVar31 = 0;
                }
                else {
                  lVar26 = (longlong)(short)uVar33;
                  if (uVar33 < 4) {
                    uVar36 = 0;
                    uVar31 = 0;
LAB_1400bc199:
                    lVar41 = lVar26 - uVar36;
                    pbVar9 = (byte *)(lVar16 + uVar36 * 0x18 + 0x12);
                    do {
                      uVar31 = uVar31 + ((*pbVar9 & 0x20) == 0);
                      pbVar9 = pbVar9 + 0x18;
                      lVar41 = lVar41 + -1;
                    } while (lVar41 != 0);
                  }
                  else if (uVar33 < 0x10) {
                    uVar31 = 0;
                    uVar37 = 0;
LAB_1400bc10c:
                    uVar43 = (int)(short)uVar33 & 0x7ffc;
                    uVar36 = (ulonglong)uVar43;
                    sVar48 = 0;
                    sVar49 = 0;
                    sVar51 = 0;
                    puVar39 = (ushort *)(lVar16 + uVar37 * 0x18 + 0x5a);
                    lVar41 = uVar37 - uVar36;
                    do {
                      uVar31 = uVar31 + ((puVar39[-0x24] ^ 0xffff) >> 5 & 1);
                      sVar48 = sVar48 + ((puVar39[-0x18] ^ 0xffff) >> 5 & 1);
                      sVar49 = sVar49 + ((puVar39[-0xc] ^ 0xffff) >> 5 & 1);
                      sVar51 = sVar51 + ((*puVar39 ^ 0xffff) >> 5 & 1);
                      puVar39 = puVar39 + 0x30;
                      lVar41 = lVar41 + 4;
                    } while (lVar41 != 0);
                    uVar31 = sVar51 + sVar48 + sVar49 + uVar31;
                    if (uVar43 != (int)(short)uVar33) goto LAB_1400bc199;
                  }
                  else {
                    uVar43 = (int)(short)uVar33 & 0x7ff0;
                    uVar36 = (ulonglong)uVar43;
                    sVar48 = 0;
                    sVar49 = 0;
                    sVar51 = 0;
                    sVar50 = 0;
                    sVar52 = 0;
                    sVar53 = 0;
                    sVar54 = 0;
                    sVar55 = 0;
                    lVar41 = 0;
                    sVar56 = 0;
                    sVar57 = 0;
                    sVar58 = 0;
                    sVar59 = 0;
                    sVar60 = 0;
                    sVar61 = 0;
                    sVar62 = 0;
                    sVar64 = 0;
                    do {
                      sVar56 = sVar56 + ((*(ushort *)(lVar16 + 0x12 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar57 = sVar57 + ((*(ushort *)(lVar16 + 0x2a + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar58 = sVar58 + ((*(ushort *)(lVar16 + 0x42 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar59 = sVar59 + ((*(ushort *)(lVar16 + 0x5a + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar60 = sVar60 + ((*(ushort *)(lVar16 + 0x72 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar61 = sVar61 + ((*(ushort *)(lVar16 + 0x8a + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar62 = sVar62 + ((*(ushort *)(lVar16 + 0xa2 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar64 = sVar64 + ((*(ushort *)(lVar16 + 0xba + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar48 = sVar48 + ((*(ushort *)(lVar16 + 0xd2 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar49 = sVar49 + ((*(ushort *)(lVar16 + 0xea + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar51 = sVar51 + ((*(ushort *)(lVar16 + 0x102 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar50 = sVar50 + ((*(ushort *)(lVar16 + 0x11a + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar52 = sVar52 + ((*(ushort *)(lVar16 + 0x132 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar53 = sVar53 + ((*(ushort *)(lVar16 + 0x14a + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar54 = sVar54 + ((*(ushort *)(lVar16 + 0x162 + lVar41) ^ 0xffff) >> 5 & 1);
                      sVar55 = sVar55 + ((*(ushort *)(lVar16 + 0x17a + lVar41) ^ 0xffff) >> 5 & 1);
                      lVar41 = lVar41 + 0x180;
                    } while ((ulonglong)((short)uVar33 * 8 & 0x3ff80) * 3 != lVar41);
                    uVar31 = sVar55 + sVar64 + sVar50 + sVar59 + sVar53 + sVar61 + sVar49 + sVar57 +
                             sVar54 + sVar62 + sVar51 + sVar58 + sVar52 + sVar60 + sVar48 + sVar56;
                    if (uVar43 != (int)(short)uVar33) {
                      uVar37 = uVar36;
                      if ((uVar33 & 0xc) == 0) goto LAB_1400bc199;
                      goto LAB_1400bc10c;
                    }
                  }
                  plVar20 = local_a0;
                }
                if ((*(byte *)(lVar16 + 0x12 + lVar26 * 0x18) & 0x20) != 0) {
                  uVar31 = (uVar33 - uVar31) + (short)param_2[7];
                }
              }
              uVar43 = (int)(short)uVar31 + local_12c;
              iVar34 = (int)plVar20[0x13];
              lVar16 = (longlong)iVar34;
              if (*(int *)((longlong)plVar20 + 0x9c) <= iVar34) {
                uVar23 = 0x4f;
                goto LAB_1400bc255;
              }
              *(int *)(plVar20 + 0x13) = iVar34 + 1;
              lVar26 = plVar20[0x12];
              *(undefined4 *)(lVar26 + lVar16 * 0x18) = 0x4f;
              *(uint *)(lVar26 + 4 + lVar16 * 0x18) = uVar43;
              goto LAB_1400bc22a;
            }
            *(uint *)(local_b8 + 8) = local_d8;
            FUN_14007ab60((longlong *)local_b8,
                          *(char **)(*(longlong *)(lVar30 + 0x50) + 8 + uVar42 * 0x20),
                          (int)local_b0 + iVar29);
            *(undefined4 *)(ppuVar11 + 8) = 0;
            plVar20 = local_a0;
          }
          uVar42 = uVar42 + 1;
          uVar36 = (ulonglong)*(ushort *)(lVar30 + 0x60);
        } while (uVar42 < uVar36);
        uVar43 = *(uint *)(local_160 + lVar10 * 4);
        ppuVar11 = local_b8;
      }
      uVar42 = local_b0;
      iVar34 = (int)plVar20[0x13];
      lVar10 = (longlong)iVar34;
      iVar29 = (int)local_120;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar16 = plVar20[0x12];
        *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x5f;
        *(int *)(lVar16 + 4 + lVar10 * 0x18) = (int)local_b0;
        *(int *)(lVar16 + 8 + lVar10 * 0x18) = (int)uVar36;
        *(uint *)(lVar16 + 0xc + lVar10 * 0x18) = uVar43;
        *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x5f,(int)local_b0,(int)uVar36,uVar43);
        plVar20 = local_a0;
      }
      if ((local_100 == lVar30 && local_ee == '\0') ||
         (bVar19 = *(byte *)(lVar30 + 0x62), bVar19 == 0)) goto LAB_1400bc490;
      uVar43 = (uint)bVar19;
      if (bVar19 == 0xb) {
        uVar43 = 2;
      }
      uVar35 = (uint)local_a1;
      if (local_a1 == 0xb) {
        uVar35 = uVar43;
      }
      if (plVar14 != (longlong *)0x0) {
        uVar35 = (uint)((char)plVar14[5] != '\0') * 2 + 4;
      }
      local_170 = (ulonglong)uVar35;
      if ((((iVar29 == 0) && (*(longlong *)(lVar30 + 0x28) == 0)) && (local_100 == lVar30)) &&
         (uVar35 == 5)) {
        uVar36 = local_118[6];
        if ((uVar36 & 0x2000) != 0) {
          lVar10 = FUN_1400b0210((longlong *)ppuVar11,param_2,0x7f,(int *)0x0,(uint *)0x0);
          plVar20 = local_a0;
          if (lVar10 != 0) goto LAB_1400bc374;
          uVar36 = local_118[6];
        }
        if ((uVar36 & 0x4000) == 0) goto LAB_1400bc490;
        if (param_2[9] != 0) goto LAB_1400bc374;
        pbVar9 = (byte *)*param_2;
        lVar10 = param_2[0xc];
        puVar40 = (uint *)(lVar10 + 0x50);
        if (*(longlong *)(lVar10 + 0x60) == 0) {
          puVar28 = (uint *)(lVar10 + 0x54);
        }
        else {
          bVar19 = *pbVar9;
          if (bVar19 == 0) {
            uVar43 = 0;
          }
          else {
            uVar43 = 0;
            pbVar27 = pbVar9;
            do {
              pbVar27 = pbVar27 + 1;
              uVar43 = ((byte)(&DAT_1400fd2b0)[bVar19] + uVar43) * -0x61c8864f;
              bVar19 = *pbVar27;
            } while (bVar19 != 0);
          }
          puVar40 = (uint *)(*(longlong *)(lVar10 + 0x60) +
                            ((ulonglong)uVar43 % (ulonglong)*puVar40) * 0x10);
          uVar42 = local_b0;
          puVar28 = puVar40;
        }
        uVar43 = *puVar28;
        puVar28 = (uint *)&DAT_14011eb38;
        if (uVar43 != 0) {
          puVar28 = puVar40 + 2;
LAB_1400bd44e:
          puVar28 = *(uint **)puVar28;
          uVar43 = uVar43 - 1;
          lVar10 = 0;
          do {
            bVar19 = *(byte *)(*(longlong *)(puVar28 + 6) + lVar10);
            plVar20 = local_a0;
            if (bVar19 == pbVar9[lVar10]) {
              if ((ulonglong)bVar19 == 0) {
                break;
              }
            }
            else {
              uVar42 = local_b0;
              if ((&DAT_1400fd2b0)[bVar19] != (&DAT_1400fd2b0)[pbVar9[lVar10]]) goto LAB_1400bd493;
            }
            lVar10 = lVar10 + 1;
          } while( true );
        }
        goto LAB_1400bd4ae;
      }
      goto LAB_1400bc374;
    }
    goto LAB_1400bcda0;
  }
LAB_1400bd4cd:
  uVar43 = local_e4;
  uVar38 = local_154;
  iVar29 = (int)local_140;
  if (iVar29 != 0) {
    iVar34 = (int)plVar20[0x13];
    lVar30 = (longlong)iVar34;
    if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
      *(int *)(plVar20 + 0x13) = iVar34 + 1;
      lVar10 = plVar20[0x12];
      *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0xb;
      *(int *)(lVar10 + 8 + lVar30 * 0x18) = iVar29;
      *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
      *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar20,0xb,0,iVar29,0);
      plVar20 = local_a0;
    }
    if (*(char *)(*plVar20 + 99) == '\0') {
      iVar29 = (int)plVar20[0x13] + -1;
      if (-1 < local_184) {
        iVar29 = local_184;
      }
      puVar22 = (undefined1 *)((longlong)iVar29 * 0x18 + plVar20[0x12]);
    }
    else {
      puVar22 = &DAT_14011eb68;
    }
    *(int *)(puVar22 + 8) = (int)plVar20[0x13];
  }
  if (local_cc == 0) goto LAB_1400bd7ed;
  iVar29 = (int)plVar20[0x13];
  lVar30 = (longlong)iVar29;
  if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
    *(int *)(plVar20 + 0x13) = iVar29 + 1;
    lVar10 = plVar20[0x12];
    *(undefined4 *)(lVar10 + lVar30 * 0x18) = 0x14;
    *(int *)(lVar10 + 4 + lVar30 * 0x18) = local_c0;
    *(uint *)(lVar10 + 8 + lVar30 * 0x18) = uVar43;
    *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
    *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar20,0x14,local_c0,uVar43,0);
    plVar20 = local_a0;
  }
  iVar29 = (int)plVar20[0x13];
  lVar30 = (longlong)iVar29;
  uVar24 = (undefined4)local_e0;
  if (local_100 == 0) {
    if (param_7 != 0) {
      if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar29 + 1;
        lVar10 = plVar20[0x12];
        *(undefined4 *)(lVar10 + lVar30 * 0x18) = 0x35;
        *(uint *)(lVar10 + 4 + lVar30 * 0x18) = param_6;
        *(undefined4 *)(lVar10 + 8 + lVar30 * 0x18) = uVar24;
        *(int *)(lVar10 + 0xc + lVar30 * 0x18) = param_7;
        *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x35,param_6,uVar24,param_7);
        plVar20 = local_a0;
      }
      iVar29 = (int)plVar20[0x13];
      if (0 < (longlong)iVar29) {
        *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)iVar29 * 0x18) = 0x90;
      }
    }
    if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
      *(int *)(plVar20 + 0x13) = iVar29 + 1;
      lVar30 = plVar20[0x12];
      lVar10 = (longlong)iVar29;
      *(undefined4 *)(lVar30 + lVar10 * 0x18) = 0x21;
      *(int *)(lVar30 + 4 + lVar10 * 0x18) = local_bc;
      *(int *)(lVar30 + 8 + lVar10 * 0x18) = (int)local_e0;
      *(uint *)(lVar30 + 0xc + lVar10 * 0x18) = param_6;
      *(undefined8 *)(lVar30 + 0x10 + lVar10 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar20,0x21,local_bc,(int)local_e0,param_6);
    }
    FUN_1400bdd00((longlong *)ppuVar11,2,(longlong)param_2);
LAB_1400bd7b2:
    plVar20 = local_a0;
  }
  else {
    if (*(int *)((longlong)plVar20 + 0x9c) <= iVar29) {
      FUN_1400535b0((longlong)plVar20,0xb,0,uVar24,0);
      goto LAB_1400bd7b2;
    }
    *(int *)(plVar20 + 0x13) = iVar29 + 1;
    lVar10 = plVar20[0x12];
    *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0xb;
    *(undefined4 *)(lVar10 + 8 + lVar30 * 0x18) = uVar24;
    *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
    *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
  }
  plVar14 = (longlong *)plVar20[3];
  if (*(int *)((longlong)plVar14 + 0x44) + (int)plVar14[9] < 0) {
    FUN_14007fcb0(plVar14,(longlong)plVar20,~uVar43);
    plVar20 = local_a0;
  }
  else {
    *(int *)(plVar14[10] + (longlong)(int)~uVar43 * 4) = (int)plVar20[0x13];
  }
LAB_1400bd7ed:
  if ((*(byte *)(param_2 + 6) & 0x80) == 0) {
    uVar24 = *(undefined4 *)(local_160 + (longlong)(int)uVar36 * 4);
    lVar30 = param_2[7];
    iVar29 = (int)plVar20[0x13];
    lVar10 = (longlong)iVar29;
    if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
      *(int *)(plVar20 + 0x13) = iVar29 + 1;
      lVar16 = plVar20[0x12];
      *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x5f;
      *(uint *)(lVar16 + 4 + lVar10 * 0x18) = param_6 + 1;
      *(int *)(lVar16 + 8 + lVar10 * 0x18) = (int)(short)lVar30;
      *(undefined4 *)(lVar16 + 0xc + lVar10 * 0x18) = uVar24;
      *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar20,0x5f,param_6 + 1,(int)(short)lVar30,uVar24);
      plVar20 = local_a0;
    }
    if ((char)uVar38 == '\0') {
      FUN_140082060(plVar20,(longlong)param_2,0);
    }
  }
  *param_11 = local_d0;
  return;
LAB_1400bb36f:
  puVar28 = (uint *)&DAT_14011eb38;
  if (uVar43 == 0) goto LAB_1400bb40c;
  goto LAB_1400bb32a;
LAB_1400bb3fc:
  puVar28 = (uint *)&DAT_14011eb38;
  if (uVar43 == 0) goto LAB_1400bb40c;
  goto LAB_1400bb3b2;
LAB_1400bd493:
  if (uVar43 == 0) goto code_r0x0001400bd49e;
  goto LAB_1400bd44e;
code_r0x0001400bd49e:
  puVar28 = (uint *)&DAT_14011eb38;
LAB_1400bd4ae:
  if (*(longlong *)(puVar28 + 4) == 0) {
LAB_1400bc490:
    plVar5 = (longlong *)plVar20[3];
    if (*(int *)((longlong)plVar5 + 0x44) + (int)plVar5[9] < 0) {
      FUN_14007fcb0(plVar5,(longlong)plVar20,-(int)local_138);
      plVar20 = local_a0;
    }
    else {
      *(int *)(plVar5[10] + (longlong)-(int)local_138 * 4) = (int)plVar20[0x13];
    }
    goto LAB_1400bcda0;
  }
LAB_1400bc374:
  iVar34 = iVar29 + param_5;
  uVar33 = *(ushort *)(lVar30 + 0x5e);
  iVar29 = (int)plVar20[0x13];
  if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
    lVar16 = (longlong)iVar29;
    *(int *)(plVar20 + 0x13) = iVar29 + 1;
    lVar10 = plVar20[0x12];
    *(undefined4 *)(lVar10 + lVar16 * 0x18) = 0x1d;
    *(int *)(lVar10 + 4 + lVar16 * 0x18) = iVar34;
    *(uint *)(lVar10 + 8 + lVar16 * 0x18) = local_d4;
    *(int *)(lVar10 + 0xc + lVar16 * 0x18) = (int)uVar42;
    *(undefined8 *)(lVar10 + 0x10 + lVar16 * 0x18) = 0;
  }
  else {
    iVar29 = FUN_1400535b0((longlong)plVar20,0x1d,iVar34,local_d4,(int)uVar42);
    plVar20 = local_a0;
  }
  lVar10 = local_100;
  if (*(char *)(*plVar20 + 99) == '\0') {
    lVar16 = plVar20[0x12];
    *(undefined1 *)(lVar16 + 1 + (longlong)iVar29 * 0x18) = 0xfd;
    *(uint *)(lVar16 + 0x10 + (longlong)iVar29 * 0x18) = (uint)uVar33;
  }
  if (local_100 != lVar30) {
    iVar8 = (int)local_148;
    if (iVar8 == 1) {
      if (*(char *)((longlong)ppuVar11 + 0x1f) == '\0') {
        uVar42 = (ulonglong)(*(int *)(ppuVar11 + 7) + 1U);
        *(uint *)(ppuVar11 + 7) = *(int *)(ppuVar11 + 7) + 1U;
      }
      else {
        bVar19 = *(char *)((longlong)ppuVar11 + 0x1f) - 1;
        *(byte *)((longlong)ppuVar11 + 0x1f) = bVar19;
        uVar42 = (ulonglong)*(uint *)((longlong)ppuVar11 + (ulonglong)bVar19 * 4 + 200);
      }
    }
    else if (*(int *)(ppuVar11 + 5) < iVar8) {
      uVar42 = (ulonglong)(*(int *)(ppuVar11 + 7) + 1);
      *(int *)(ppuVar11 + 7) = *(int *)(ppuVar11 + 7) + iVar8;
    }
    else {
      uVar42 = (ulonglong)*(uint *)((longlong)ppuVar11 + 0x2c);
      *(uint *)((longlong)ppuVar11 + 0x2c) = iVar8 + *(uint *)((longlong)ppuVar11 + 0x2c);
      *(int *)(ppuVar11 + 5) = *(int *)(ppuVar11 + 5) - iVar8;
    }
  }
  local_124 = iVar29;
  local_110 = uVar42;
  local_e8 = iVar34;
  if (param_7 == 0) {
    if ((int)local_170 == 5) goto LAB_1400bc596;
  }
  else {
LAB_1400bc596:
    local_110._0_4_ = (int)uVar42;
    iVar29 = (int)local_110;
    if ((*(byte *)(param_2 + 6) & 0x80) == 0) {
      iVar29 = (int)plVar20[0x13];
      lVar10 = (longlong)iVar29;
      if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar29 + 1;
        lVar16 = plVar20[0x12];
        *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x8c;
        *(int *)(lVar16 + 4 + lVar10 * 0x18) = iVar34;
        *(int *)(lVar16 + 8 + lVar10 * 0x18) = (int)local_110;
        *(undefined4 *)(lVar16 + 0xc + lVar10 * 0x18) = 0;
        *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        iVar29 = (int)local_110;
        FUN_1400535b0((longlong)plVar20,0x8c,iVar34,iVar29,0);
        plVar20 = local_a0;
      }
      if (param_7 != 0) {
        iVar29 = (int)plVar20[0x13];
        lVar10 = (longlong)iVar29;
        if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
          *(int *)(plVar20 + 0x13) = iVar29 + 1;
          lVar16 = plVar20[0x12];
          *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x35;
          *(int *)(lVar16 + 4 + lVar10 * 0x18) = (int)local_110;
          *(uint *)(lVar16 + 8 + lVar10 * 0x18) = local_d4;
          *(int *)(lVar16 + 0xc + lVar10 * 0x18) = param_7;
          *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar20,0x35,(int)local_110,local_d4,param_7);
          plVar20 = local_a0;
        }
        if (0 < (longlong)(int)plVar20[0x13]) {
          *(undefined2 *)(plVar20[0x12] + -0x16 + (longlong)(int)plVar20[0x13] * 0x18) = 0x90;
        }
      }
    }
    else {
      if ((local_100 != lVar30) && (*(short *)(local_100 + 0x5e) != 0)) {
        uVar36 = 0;
        do {
          iVar8 = -1;
          if ((ulonglong)*(ushort *)(lVar30 + 0x60) != 0) {
            uVar42 = 0;
            do {
              if (*(short *)(*(longlong *)(lVar10 + 8) + uVar36 * 2) ==
                  *(short *)(*(longlong *)(lVar30 + 8) + uVar42 * 2)) {
                iVar8 = (int)(short)uVar42;
                break;
              }
              uVar42 = uVar42 + 1;
            } while (*(ushort *)(lVar30 + 0x60) != uVar42);
          }
          iVar7 = (int)uVar36 + iVar29;
          iVar32 = (int)plVar20[0x13];
          lVar16 = (longlong)iVar32;
          if (iVar32 < *(int *)((longlong)plVar20 + 0x9c)) {
            *(int *)(plVar20 + 0x13) = iVar32 + 1;
            lVar26 = plVar20[0x12];
            *(undefined4 *)(lVar26 + lVar16 * 0x18) = 0x5c;
            *(int *)(lVar26 + 4 + lVar16 * 0x18) = iVar34;
            *(int *)(lVar26 + 8 + lVar16 * 0x18) = iVar8;
            *(int *)(lVar26 + 0xc + lVar16 * 0x18) = iVar7;
            *(undefined8 *)(lVar26 + 0x10 + lVar16 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar20,0x5c,iVar34,iVar8,iVar7);
            plVar20 = local_a0;
          }
          uVar36 = uVar36 + 1;
        } while (uVar36 < *(ushort *)(lVar10 + 0x5e));
      }
      if (param_7 != 0) {
        local_ec = (uint)*(ushort *)(local_100 + 0x5e);
        if (local_ec != 0) {
          local_180 = local_110;
          if ((*(uint *)(lVar30 + 100) & 3) == 2) {
            local_180 = local_b0;
          }
          local_180 = local_180 & 0xffffffff;
          local_ec = local_ec + (int)plVar20[0x13];
          uVar23 = 0x34;
          uVar36 = 0;
          do {
            pbVar9 = *(byte **)(*(longlong *)(local_100 + 0x40) + uVar36 * 8);
            puVar6 = *local_b8;
            bVar19 = puVar6[0x60];
            bVar2 = puVar6[0xc5];
            plVar20 = (longlong *)
                      FUN_14004dff0((longlong)puVar6,(ulonglong)bVar19,pbVar9,(uint)bVar2);
            if ((bVar2 == 0) && ((plVar20 == (longlong *)0x0 || (plVar20[3] == 0)))) {
              plVar20 = FUN_1400561a0((ulonglong *)local_b8,(ulonglong)bVar19,plVar20,pbVar9);
            }
            param_2 = local_c8;
            iVar34 = local_e8;
            bVar45 = uVar36 == *(ushort *)(local_100 + 0x5e) - 1;
            if (bVar45) {
              local_ec = local_d4;
            }
            uVar33 = *(ushort *)(*(longlong *)(local_100 + 8) + uVar36 * 2);
            uVar42 = (ulonglong)(short)uVar33;
            if (bVar45) {
              uVar23 = 0x35;
            }
            if ((-1 < (longlong)uVar42) && ((*(uint *)(local_c8 + 6) & 0x20) != 0)) {
              lVar10 = local_c8[1];
              uVar43 = (uint)(short)uVar33;
              if (uVar33 == 0) {
                uVar42 = 0;
                uVar31 = 0;
              }
              else {
                if (uVar33 < 4) {
                  uVar37 = 0;
                  uVar31 = 0;
                }
                else {
                  if (uVar33 < 0x10) {
                    uVar31 = 0;
                    uVar21 = 0;
                  }
                  else {
                    uVar37 = (ulonglong)(uVar43 & 0x7ff0);
                    sVar48 = 0;
                    sVar49 = 0;
                    sVar51 = 0;
                    sVar50 = 0;
                    sVar52 = 0;
                    sVar53 = 0;
                    sVar54 = 0;
                    sVar55 = 0;
                    lVar16 = 0;
                    sVar56 = 0;
                    sVar57 = 0;
                    sVar58 = 0;
                    sVar59 = 0;
                    sVar60 = 0;
                    sVar61 = 0;
                    sVar62 = 0;
                    sVar64 = 0;
                    do {
                      sVar56 = sVar56 + ((*(ushort *)(lVar10 + 0x12 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar57 = sVar57 + ((*(ushort *)(lVar10 + 0x2a + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar58 = sVar58 + ((*(ushort *)(lVar10 + 0x42 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar59 = sVar59 + ((*(ushort *)(lVar10 + 0x5a + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar60 = sVar60 + ((*(ushort *)(lVar10 + 0x72 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar61 = sVar61 + ((*(ushort *)(lVar10 + 0x8a + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar62 = sVar62 + ((*(ushort *)(lVar10 + 0xa2 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar64 = sVar64 + ((*(ushort *)(lVar10 + 0xba + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar48 = sVar48 + ((*(ushort *)(lVar10 + 0xd2 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar49 = sVar49 + ((*(ushort *)(lVar10 + 0xea + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar51 = sVar51 + ((*(ushort *)(lVar10 + 0x102 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar50 = sVar50 + ((*(ushort *)(lVar10 + 0x11a + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar52 = sVar52 + ((*(ushort *)(lVar10 + 0x132 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar53 = sVar53 + ((*(ushort *)(lVar10 + 0x14a + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar54 = sVar54 + ((*(ushort *)(lVar10 + 0x162 + lVar16) ^ 0xffff) >> 5 & 1);
                      sVar55 = sVar55 + ((*(ushort *)(lVar10 + 0x17a + lVar16) ^ 0xffff) >> 5 & 1);
                      lVar16 = lVar16 + 0x180;
                    } while ((ulonglong)((short)uVar33 * 8 & 0x3ff80) * 3 != lVar16);
                    uVar31 = sVar55 + sVar64 + sVar50 + sVar59 + sVar53 + sVar61 + sVar49 + sVar57 +
                             sVar54 + sVar62 + sVar51 + sVar58 + sVar52 + sVar60 + sVar48 + sVar56;
                    if ((uVar43 & 0x7ff0) == uVar43) goto LAB_1400bcb84;
                    uVar21 = uVar37;
                    if ((uVar42 & 0xc) == 0) goto LAB_1400bcb49;
                  }
                  uVar37 = (ulonglong)(uVar43 & 0x7ffc);
                  sVar48 = 0;
                  sVar49 = 0;
                  sVar51 = 0;
                  puVar39 = (ushort *)(lVar10 + uVar21 * 0x18 + 0x5a);
                  lVar16 = uVar21 - uVar37;
                  do {
                    uVar31 = uVar31 + ((puVar39[-0x24] ^ 0xffff) >> 5 & 1);
                    sVar48 = sVar48 + ((puVar39[-0x18] ^ 0xffff) >> 5 & 1);
                    sVar49 = sVar49 + ((puVar39[-0xc] ^ 0xffff) >> 5 & 1);
                    sVar51 = sVar51 + ((*puVar39 ^ 0xffff) >> 5 & 1);
                    puVar39 = puVar39 + 0x30;
                    lVar16 = lVar16 + 4;
                  } while (lVar16 != 0);
                  uVar31 = sVar51 + sVar48 + sVar49 + uVar31;
                  if ((uVar43 & 0x7ffc) == uVar43) goto LAB_1400bcb84;
                }
LAB_1400bcb49:
                lVar16 = uVar42 - uVar37;
                pbVar9 = (byte *)(lVar10 + uVar37 * 0x18 + 0x12);
                do {
                  uVar31 = uVar31 + ((*pbVar9 & 0x20) == 0);
                  pbVar9 = pbVar9 + 0x18;
                  lVar16 = lVar16 + -1;
                } while (lVar16 != 0);
              }
LAB_1400bcb84:
              if ((*(byte *)(lVar10 + 0x12 + uVar42 * 0x18) & 0x20) == 0) {
                uVar33 = uVar31;
              }
              else {
                uVar33 = (uVar33 - uVar31) + (short)local_c8[7];
              }
            }
            FUN_140073cc0(local_a0,uVar23,(short)uVar33 + local_188,local_ec,
                          (int)local_180 + (int)uVar36,plVar20,0xfffffffe);
            if (0 < (longlong)(int)local_a0[0x13]) {
              *(undefined2 *)(local_a0[0x12] + -0x16 + (longlong)(int)local_a0[0x13] * 0x18) = 0x90;
            }
            uVar36 = uVar36 + 1;
            plVar20 = local_a0;
          } while (uVar36 < *(ushort *)(local_100 + 0x5e));
        }
      }
    }
  }
  ppuVar11 = local_b8;
  iVar32 = local_bc;
  iVar8 = (int)local_170;
  if (iVar8 - 1U < 3) {
    FUN_14008ba50((longlong *)local_b8,iVar8,lVar30);
    iVar29 = (int)local_120;
    plVar20 = local_a0;
LAB_1400bcc2a:
    iVar8 = (int)local_138;
    iVar34 = (int)local_b0;
  }
  else {
    iVar29 = (int)local_120;
    if (iVar8 == 4) {
LAB_1400bc631:
      iVar34 = (int)plVar20[0x13];
      lVar30 = (longlong)iVar34;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar10 = plVar20[0x12];
        *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0xb;
        *(uint *)(lVar10 + 8 + lVar30 * 0x18) = param_10;
        *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0xb,0,param_10,0);
        plVar20 = local_a0;
      }
      goto LAB_1400bcc2a;
    }
    if (iVar8 == 6) {
      FUN_1400bde00((longlong *)local_b8,local_150,(longlong)param_2,lVar30,iVar34);
      plVar20 = local_a0;
      goto LAB_1400bc631;
    }
    iVar29 = (int)plVar20[0x13];
    lVar10 = (longlong)iVar29;
    if (local_c0 != 0) {
      ppuVar17 = (undefined **)local_b8[0x14];
      if ((undefined **)local_b8[0x14] == (undefined **)0x0) {
        ppuVar17 = local_b8;
      }
      *(undefined1 *)(ppuVar17 + 4) = 1;
      local_cc = local_cc + 1;
    }
    iVar34 = (int)local_b0;
    if (local_ed == '\0') {
      FUN_1400b10f0(local_b8,param_2,local_f8,local_bc,param_5,(int)local_110,(short)local_148,0,5,
                    local_100 == lVar30,local_e8);
      plVar20 = local_a0;
    }
    else {
      if (iVar29 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar29 + 1;
        lVar16 = plVar20[0x12];
        *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0xa5;
        *(int *)(lVar16 + 4 + lVar10 * 0x18) = local_bc;
        *(undefined1 (*) [16])(lVar16 + 8 + lVar10 * 0x18) = (undefined1  [16])0x0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0xa5,local_bc,0,0);
      }
      FUN_1400b10f0(ppuVar11,param_2,local_f8,iVar32,param_5,(int)local_110,(short)local_148,0,5,
                    local_100 == lVar30,local_e8);
      iVar34 = (int)plVar20[0x13];
      lVar10 = (longlong)iVar34;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar16 = plVar20[0x12];
        *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0xa6;
        *(int *)(lVar16 + 4 + lVar10 * 0x18) = iVar32;
        *(undefined1 (*) [16])(lVar16 + 8 + lVar10 * 0x18) = (undefined1  [16])0x0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0xa6,iVar32,0,0);
        plVar20 = local_a0;
      }
      iVar34 = (int)local_b0;
    }
    local_d0 = 1;
    if (local_c0 != 0) {
      iVar8 = (int)plVar20[0x13];
      lVar10 = (longlong)iVar8;
      if (iVar8 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar8 + 1;
        lVar16 = plVar20[0x12];
        *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x54;
        *(int *)(lVar16 + 4 + lVar10 * 0x18) = local_c0;
        *(undefined8 *)(lVar16 + 8 + lVar10 * 0x18) = 1;
        *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0x54,local_c0,1,0);
        plVar20 = local_a0;
      }
      iVar8 = (int)plVar20[0x13];
      if (iVar8 < *(int *)((longlong)plVar20 + 0x9c)) {
        lVar16 = (longlong)iVar8;
        *(int *)(plVar20 + 0x13) = iVar8 + 1;
        lVar10 = plVar20[0x12];
        *(undefined1 *)(lVar10 + lVar16 * 0x18) = 0xb;
        *(undefined1 (*) [16])(lVar10 + 1 + lVar16 * 0x18) = (undefined1  [16])0x0;
        *(undefined8 *)(lVar10 + 0x10 + lVar16 * 0x18) = 0;
      }
      else {
        iVar8 = FUN_1400535b0((longlong)plVar20,0xb,0,0,0);
        plVar20 = local_a0;
      }
      plVar5 = (longlong *)plVar20[3];
      if (*(int *)((longlong)plVar5 + 0x44) + (int)plVar5[9] < 0) {
        FUN_14007fcb0(plVar5,(longlong)plVar20,~local_e4);
        plVar20 = local_a0;
      }
      else {
        *(int *)(plVar5[10] + (longlong)(int)~local_e4 * 4) = (int)plVar20[0x13];
      }
      local_e4 = *(int *)((longlong)ppuVar11 + 0x44) - 1;
      *(uint *)((longlong)ppuVar11 + 0x44) = local_e4;
      if (*(longlong *)(lVar30 + 0x48) != 0) {
        iVar32 = (int)plVar20[0x13];
        lVar10 = (longlong)iVar32;
        if (iVar32 < *(int *)((longlong)plVar20 + 0x9c)) {
          *(int *)(plVar20 + 0x13) = iVar32 + 1;
          lVar16 = plVar20[0x12];
          *(undefined4 *)(lVar16 + lVar10 * 0x18) = 0x32;
          *(int *)(lVar16 + 4 + lVar10 * 0x18) = (int)local_198;
          *(uint *)(lVar16 + 8 + lVar10 * 0x18) = local_e4;
          *(undefined4 *)(lVar16 + 0xc + lVar10 * 0x18) = 0;
          *(undefined8 *)(lVar16 + 0x10 + lVar10 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar20,0x32,(int)local_198,local_e4,0);
          plVar20 = local_a0;
        }
      }
      if (0 < iVar29 - local_124) {
        iVar32 = (iVar29 - local_124) + 1;
        iVar29 = local_124;
        do {
          plVar5 = local_a0;
          iVar34 = iVar29;
          if (iVar29 < 0) {
            iVar34 = (int)plVar20[0x13] + -1;
          }
          pbVar9 = &DAT_14011eb68;
          if (*(char *)(*plVar20 + 99) == '\0') {
            pbVar9 = (byte *)((longlong)iVar34 * 0x18 + plVar20[0x12]);
          }
          bVar19 = *pbVar9;
          if (bVar19 != 0x8c) {
            uVar43 = local_e4;
            if (((&DAT_140100250)[(uint)bVar19] & 1) == 0) {
              uVar43 = *(uint *)(pbVar9 + 8);
            }
            uVar3 = *(undefined2 *)(pbVar9 + 2);
            plVar20 = (longlong *)(longlong)(int)*(longlong **)(pbVar9 + 0x10);
            if ((int)(char)pbVar9[1] != 0xfffffffd) {
              plVar20 = *(longlong **)(pbVar9 + 0x10);
            }
            FUN_140073cc0(local_a0,bVar19,*(undefined4 *)(pbVar9 + 4),uVar43,
                          *(undefined4 *)(pbVar9 + 0xc),plVar20,(int)(char)pbVar9[1]);
            ppuVar11 = local_b8;
            plVar20 = plVar5;
            if (0 < (longlong)(int)plVar5[0x13]) {
              *(undefined2 *)(plVar5[0x12] + -0x16 + (longlong)(int)plVar5[0x13] * 0x18) = uVar3;
            }
          }
          iVar29 = iVar29 + 1;
          iVar32 = iVar32 + -1;
          iVar34 = (int)local_b0;
        } while (1 < iVar32);
      }
      FUN_14008ba50((longlong *)ppuVar11,2,lVar30);
      puVar22 = &DAT_14011eb68;
      if (*(char *)(*local_a0 + 99) == '\0') {
        iVar29 = (int)local_a0[0x13] + -1;
        if (-1 < iVar8) {
          iVar29 = iVar8;
        }
        puVar22 = (undefined1 *)((longlong)iVar29 * 0x18 + local_a0[0x12]);
      }
      *(int *)(puVar22 + 8) = (int)local_a0[0x13];
      plVar20 = local_a0;
      param_2 = local_c8;
    }
    iVar29 = (int)local_120;
    iVar8 = (int)local_138;
  }
  plVar5 = (longlong *)plVar20[3];
  if (*(int *)((longlong)plVar5 + 0x44) + (int)plVar5[9] < 0) {
    FUN_14007fcb0(plVar5,(longlong)plVar20,-iVar8);
    plVar20 = local_a0;
  }
  else {
    *(int *)(plVar5[10] + (longlong)-iVar8 * 4) = (int)plVar20[0x13];
  }
  iVar8 = (int)local_110;
  if (iVar8 != iVar34) {
    iVar34 = (int)local_148;
    if (iVar34 == 1) {
      if (iVar8 != 0) {
        bVar19 = *(byte *)((longlong)ppuVar11 + 0x1f);
        if ((ulonglong)bVar19 < 8) {
          *(byte *)((longlong)ppuVar11 + 0x1f) = bVar19 + 1;
          *(int *)((longlong)ppuVar11 + (ulonglong)bVar19 * 4 + 200) = iVar8;
        }
      }
    }
    else if (*(int *)(ppuVar11 + 5) < iVar34) {
      *(int *)(ppuVar11 + 5) = iVar34;
      *(int *)((longlong)ppuVar11 + 0x2c) = iVar8;
    }
  }
  if (plVar14 != (longlong *)0x0) {
    if (local_104 != 0) {
      plVar5 = (longlong *)plVar14[4];
      if ((plVar5 != (longlong *)0x0) && (*plVar5 != 0)) {
        if (plVar5[7] != 0) goto LAB_1400bcda0;
      }
      iVar34 = (int)plVar20[0x13];
      lVar30 = (longlong)iVar34;
      if (iVar34 < *(int *)((longlong)plVar20 + 0x9c)) {
        *(int *)(plVar20 + 0x13) = iVar34 + 1;
        lVar10 = plVar20[0x12];
        *(undefined8 *)(lVar10 + lVar30 * 0x18) = 0xb;
        *(int *)(lVar10 + 8 + lVar30 * 0x18) = local_164;
        *(undefined4 *)(lVar10 + 0xc + lVar30 * 0x18) = 0;
        *(undefined8 *)(lVar10 + 0x10 + lVar30 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar20,0xb,0,local_164,0);
        plVar20 = local_a0;
      }
      puVar22 = &DAT_14011eb68;
      if (*(char *)(*plVar20 + 99) == '\0') {
        iVar34 = (int)plVar20[0x13] + -1;
        if (-1 < local_104) {
          iVar34 = local_104;
        }
        puVar22 = (undefined1 *)((longlong)iVar34 * 0x18 + plVar20[0x12]);
      }
      *(int *)(puVar22 + 8) = (int)plVar20[0x13];
      local_104 = 0;
    }
  }
LAB_1400bcda0:
  if ((char)local_128 == '\0') {
    uVar35 = (int)local_1a0 + 1;
    uVar36 = (ulonglong)uVar35;
    if ((int)local_1d8._0_4_ <= (int)uVar35) goto LAB_1400bd4cd;
    uVar43 = *(uint *)(local_190[(int)uVar35] + 8);
    lVar30 = *(longlong *)local_190[(int)uVar35];
    local_1a0 = uVar36;
  }
  else {
    uVar43 = iVar29 + 1;
    lVar30 = *(longlong *)(local_1d8._0_8_ + 0x28);
    local_1d8._0_8_ = lVar30;
  }
  uVar36 = (ulonglong)uVar43;
  if (lVar30 == 0) goto LAB_1400bd4cd;
  goto LAB_1400bbc38;
}

