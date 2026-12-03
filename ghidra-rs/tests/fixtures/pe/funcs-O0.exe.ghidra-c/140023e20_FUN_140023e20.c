
void FUN_140023e20(undefined1 (*param_1) [16],ulonglong param_2,ulonglong *param_3)

{
  short sVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [15];
  undefined1 auVar7 [15];
  undefined1 auVar8 [15];
  undefined1 auVar9 [15];
  undefined1 auVar10 [11];
  undefined1 auVar11 [15];
  undefined1 auVar12 [15];
  undefined1 auVar13 [11];
  undefined1 auVar14 [15];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [15];
  undefined1 auVar24 [15];
  undefined1 auVar25 [15];
  undefined1 auVar26 [15];
  undefined1 auVar27 [15];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [11];
  undefined1 auVar32 [11];
  undefined1 auVar33 [11];
  undefined1 auVar34 [14];
  undefined1 auVar35 [11];
  ushort uVar36;
  ulonglong uVar37;
  byte bVar38;
  byte bVar39;
  int iVar40;
  uint uVar41;
  ulonglong uVar42;
  int iVar43;
  uint uVar44;
  byte bVar45;
  ulonglong uVar46;
  uint uVar47;
  uint uVar48;
  undefined1 (*pauVar49) [16];
  longlong lVar50;
  uint uVar51;
  ulonglong uVar52;
  undefined1 uVar61;
  undefined1 uVar62;
  undefined1 uVar63;
  undefined1 uVar64;
  undefined4 extraout_XMM0_Dc;
  undefined8 extraout_XMM0_Qb;
  ulonglong extraout_XMM0_Qb_00;
  ulonglong extraout_XMM0_Qb_01;
  undefined1 auVar60 [16];
  undefined1 auVar59 [16];
  undefined1 auVar58 [16];
  undefined1 auVar57 [16];
  undefined1 auVar56 [16];
  undefined1 auVar55 [16];
  undefined1 auVar54 [16];
  undefined1 auVar53 [16];
  undefined1 uVar65;
  undefined1 uVar66;
  undefined1 uVar67;
  undefined1 uVar76;
  undefined1 auVar75 [16];
  undefined1 auVar74 [16];
  undefined1 auVar73 [16];
  undefined1 auVar72 [16];
  undefined1 auVar71 [16];
  undefined1 auVar70 [16];
  undefined1 auVar69 [16];
  undefined1 auVar68 [16];
  undefined1 uVar77;
  undefined1 uVar78;
  undefined1 uVar79;
  undefined1 auVar87 [16];
  undefined1 auVar86 [16];
  undefined1 auVar85 [16];
  undefined1 auVar84 [16];
  undefined1 auVar83 [16];
  undefined1 auVar82 [16];
  undefined1 auVar81 [16];
  undefined1 auVar80 [16];
  ulonglong local_118;
  ulonglong uStack_110;
  ulonglong local_108;
  ulonglong uStack_100;
  ulonglong local_f8;
  ulonglong uStack_f0;
  ulonglong local_e8;
  ulonglong uStack_e0;
  ulonglong local_d8;
  ulonglong uStack_d0;
  ulonglong local_c8;
  ulonglong uStack_c0;
  ulonglong local_b8;
  ulonglong local_b0;
  
  if (param_2 == 0) {
    uVar44 = 1;
  }
  else {
    uVar36 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar36 != 0) {
      for (; uVar36 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar47 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar44 = 0x10;
    if (uVar47 < 0x10) {
      uVar44 = uVar47;
    }
  }
  local_d8 = *param_3;
  uStack_110 = param_3[1];
  uVar44 = -uVar44 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) + uVar44) - 1 & 0xffff;
  uVar47 = uVar44 >> 2;
  switch(uVar47) {
  case 0:
    break;
  case 1:
    local_e8 = local_d8;
    uStack_e0 = uStack_110;
    uVar42 = FUN_1400244a0(&local_e8);
    *(int *)*param_1 = (int)uVar42;
    break;
  case 2:
    local_f8 = local_d8;
    uStack_f0 = uStack_110;
    uVar42 = FUN_140024410(&local_f8);
    *(ulonglong *)*param_1 = uVar42;
    break;
  case 3:
    local_108 = local_d8;
    uStack_100 = uStack_110;
    uVar42 = FUN_140024330(&local_108);
    *(ulonglong *)*param_1 = uVar42;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    local_118 = local_d8;
    uVar42 = FUN_140024330(&local_118);
    *(ulonglong *)*param_1 = uVar42;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uVar36 = (ushort)(uStack_110 >> 0x30);
    uVar42 = local_d8;
    if ((~uVar36 & 0x7fff) == 0) {
LAB_140024022:
      iVar40 = 0;
      uVar46 = uStack_110;
    }
    else if ((uStack_110 & 0x7fff000000000000) == 0) {
      if ((uStack_110 & 0xffffffffffff) == 0 && local_d8 == 0) goto LAB_140024022;
      uVar42 = uStack_110 << 0x10 | local_d8 >> 0x30;
      lVar50 = 0x3f;
      if (uVar42 != 0) {
        for (; uVar42 >> lVar50 == 0; lVar50 = lVar50 + -1) {
        }
      }
      lVar2 = 0x3f;
      if (local_d8 << 0x10 != 0) {
        for (; (local_d8 << 0x10) >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      uVar48 = (uint)lVar2 ^ 0x3f | 0x40;
      if (uVar42 != 0) {
        uVar48 = (uint)lVar50 ^ 0x3f;
      }
      bVar39 = (byte)(uVar48 + 1);
      bVar38 = bVar39 & 0x3f;
      uVar37 = local_d8 << (bVar39 & 0x3f);
      uVar42 = uVar37;
      uVar46 = uStack_110 << bVar38 | local_d8 >> 0x40 - bVar38;
      if ((uVar48 + 1 & 0x40) != 0) {
        uVar42 = 0;
        uVar46 = uVar37;
      }
      uVar46 = uVar46 & 0xffffffffffff;
      if (0x6e < (byte)uVar48) {
        uVar46 = 0;
        uVar42 = 0;
      }
      iVar40 = -0x3ffe - uVar48;
      uVar46 = uVar46 | uStack_110 & 0x8000000000000000 | 0x3ffe000000000000;
    }
    else {
      uVar46 = uStack_110 & 0x8000ffffffffffff | 0x3ffe000000000000;
      iVar40 = (uVar36 & 0x7fff) - 0x3ffe;
    }
    iVar43 = (uVar44 * 8 == iVar40) + 0x71;
    uVar41 = iVar40 - iVar43;
    uVar48 = 0;
    local_c8 = local_d8;
    uStack_c0 = uStack_110;
    if (0 < (int)uVar41) {
      local_b8 = uVar42;
      local_b0 = uVar46;
      local_d8 = FUN_14000ae00(&local_b8,iVar43);
      uStack_110 = extraout_XMM0_Qb_00;
      uVar48 = uVar41;
    }
    uStack_d0 = uStack_110;
    uVar42 = FUN_140024330(&local_d8);
    uVar41 = uVar48 >> 5;
    if (uVar41 != 0) {
      uVar46 = (ulonglong)(uVar41 << 2) - 4;
      uVar51 = (uint)uVar46;
      pauVar49 = param_1;
      if ((~uVar51 & 0x1c) != 0) {
        uVar46 = (ulonglong)(((uint)(uVar46 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar49 = 0;
          pauVar49 = (undefined1 (*) [16])(*pauVar49 + 4);
          uVar46 = uVar46 - 1;
        } while (uVar46 != 0);
      }
      if (0x1b < uVar51) {
        do {
          *pauVar49 = (undefined1  [16])0x0;
          pauVar49[1] = (undefined1  [16])0x0;
          pauVar49 = pauVar49 + 2;
        } while (pauVar49 != (undefined1 (*) [16])(*param_1 + (uVar41 << 2)));
      }
    }
    iVar40 = (int)((longlong)extraout_XMM0_Qb_01 >> 0x31);
    bVar38 = (byte)uVar48;
    *(int *)(*param_1 + (ulonglong)uVar41 * 4) = iVar40 << (bVar38 & 0x1f);
    if (uVar47 != uVar41 + 1) {
      uVar46 = (ulonglong)uVar41 * 4 + 4;
      do {
        *(int *)(*param_1 + uVar46) = iVar40;
        uVar46 = uVar46 + 4;
      } while (uVar47 * 4 != uVar46);
    }
    if (uVar44 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    bVar39 = bVar38 & 7;
    uVar46 = (extraout_XMM0_Qb_01 & 0x3ffffffffffff) << bVar39 | uVar42 >> 0x40 - bVar39;
    lVar50 = uVar42 << bVar39;
    uVar42 = (ulonglong)(uVar48 >> 3);
    bVar45 = (byte)(((extraout_XMM0_Qb_01 & 0x3ffffffffffff) << bVar39) >> 0x30);
    if (bVar39 != 6) {
      if ((uVar48 & 7) == 7) {
        (*param_1)[uVar42 + 0xf] =
             (byte)(extraout_XMM0_Qb_01 >> 0x3f) | (*param_1)[uVar42 + 0xf] & 0xfe;
      }
      else {
        bVar45 = -2 << (bVar38 + 1 & 7) & (*param_1)[uVar42 + 0xe] | bVar45;
      }
    }
    uVar37 = uVar46 << 0x18;
    uVar3 = uVar46 << 8;
    uVar4 = uVar46 << 0x28;
    uVar52 = uVar46 & 0xffffffffffffff;
    uVar5 = uVar46 << 0x38;
    (*param_1)[uVar42] = (byte)lVar50 | (*param_1)[uVar42] & ~(-1 << (bVar38 & 7));
    uVar67 = (undefined1)(uVar46 >> 8);
    uVar64 = (undefined1)uVar46;
    auVar60._8_6_ = 0;
    auVar60._0_8_ = uVar5;
    auVar60[0xe] = uVar64;
    auVar60[0xf] = uVar67;
    auVar59._14_2_ = auVar60._14_2_;
    auVar59._8_5_ = 0;
    auVar59._0_8_ = uVar5;
    auVar59[0xd] = uVar64;
    uVar63 = (undefined1)((ulonglong)lVar50 >> 0x38);
    auVar58._13_3_ = auVar59._13_3_;
    auVar58._8_4_ = 0;
    auVar58._0_8_ = uVar5;
    auVar58[0xc] = uVar63;
    auVar57._12_4_ = auVar58._12_4_;
    auVar57._8_3_ = 0;
    auVar57._0_8_ = uVar5;
    auVar57[0xb] = uVar63;
    uVar62 = (undefined1)((ulonglong)lVar50 >> 0x30);
    auVar56._11_5_ = auVar57._11_5_;
    auVar56._8_2_ = 0;
    auVar56._0_8_ = uVar5;
    auVar56[10] = uVar62;
    auVar55._10_6_ = auVar56._10_6_;
    auVar55[8] = 0;
    auVar55._0_8_ = uVar5;
    auVar55[9] = uVar62;
    uVar61 = (undefined1)((ulonglong)lVar50 >> 0x28);
    auVar54._9_7_ = auVar55._9_7_;
    auVar54[8] = uVar61;
    auVar54._0_8_ = uVar5;
    auVar17._1_8_ = auVar54._8_8_;
    auVar17[0] = uVar61;
    auVar17._9_7_ = 0;
    auVar16._10_6_ = 0;
    auVar16._0_10_ = SUB1610(auVar17 << 0x38,6);
    auVar15._11_5_ = 0;
    auVar15._0_11_ = SUB1611(auVar16 << 0x30,5);
    auVar34._12_2_ = 0;
    auVar34._0_12_ = SUB1612(auVar15 << 0x28,4);
    auVar53._0_2_ = (undefined2)((ulonglong)lVar50 >> 8);
    auVar53._2_14_ = auVar34 << 0x10;
    uVar79 = (undefined1)(uVar46 >> 0x18);
    uVar76 = (undefined1)(uVar46 >> 0x10);
    auVar75._8_6_ = 0;
    auVar75._0_8_ = uVar4;
    auVar75[0xe] = uVar76;
    auVar75[0xf] = uVar79;
    auVar74._14_2_ = auVar75._14_2_;
    auVar74._8_5_ = 0;
    auVar74._0_8_ = uVar4;
    auVar74[0xd] = uVar76;
    auVar73._13_3_ = auVar74._13_3_;
    auVar73._8_4_ = 0;
    auVar73._0_8_ = uVar4;
    auVar73[0xc] = uVar67;
    auVar72._12_4_ = auVar73._12_4_;
    auVar72._8_3_ = 0;
    auVar72._0_8_ = uVar4;
    auVar72[0xb] = uVar67;
    auVar71._11_5_ = auVar72._11_5_;
    auVar71._8_2_ = 0;
    auVar71._0_8_ = uVar4;
    auVar71[10] = uVar64;
    auVar70._10_6_ = auVar71._10_6_;
    auVar70[8] = 0;
    auVar70._0_8_ = uVar4;
    auVar70[9] = uVar64;
    auVar69._9_7_ = auVar70._9_7_;
    auVar69[8] = uVar63;
    auVar69._0_8_ = uVar4;
    auVar22._1_8_ = auVar69._8_8_;
    auVar22[0] = uVar63;
    auVar22._9_7_ = 0;
    auVar21._10_6_ = 0;
    auVar21._0_10_ = SUB1610(auVar22 << 0x38,6);
    auVar20._11_5_ = 0;
    auVar20._0_11_ = SUB1611(auVar21 << 0x30,5);
    auVar19._12_4_ = 0;
    auVar19._0_12_ = SUB1612(auVar20 << 0x28,4);
    auVar18._13_3_ = 0;
    auVar18._0_13_ = SUB1613(auVar19 << 0x20,3);
    auVar68._2_14_ = SUB1614(auVar18 << 0x18,2);
    auVar68._0_2_ = (undefined2)((ulonglong)lVar50 >> 0x18);
    uVar66 = (undefined1)(uVar52 >> 0x30);
    auVar6._8_5_ = 0;
    auVar6._0_8_ = uVar3;
    auVar6[0xd] = uVar66;
    auVar6[0xe] = (char)(uVar46 >> 0x30);
    uVar78 = (undefined1)(uVar46 >> 0x28);
    auVar7._8_4_ = 0;
    auVar7._0_8_ = uVar3;
    auVar7[0xc] = uVar78;
    auVar7._13_2_ = auVar6._13_2_;
    uVar65 = (undefined1)(uVar52 >> 0x28);
    auVar8._8_3_ = 0;
    auVar8._0_8_ = uVar3;
    auVar8[0xb] = uVar65;
    auVar8._12_3_ = auVar7._12_3_;
    uVar77 = (undefined1)(uVar46 >> 0x20);
    auVar9._8_2_ = 0;
    auVar9._0_8_ = uVar3;
    auVar9[10] = uVar77;
    auVar9._11_4_ = auVar8._11_4_;
    uVar64 = (undefined1)(uVar52 >> 0x20);
    auVar11[8] = 0;
    auVar11._0_8_ = uVar3;
    auVar11[9] = uVar64;
    auVar11._10_5_ = auVar9._10_5_;
    auVar12[8] = uVar79;
    auVar12._0_8_ = uVar3;
    auVar12._9_6_ = auVar11._9_6_;
    uVar61 = (undefined1)(uVar52 >> 0x18);
    auVar23._1_7_ = auVar12._8_7_;
    auVar23[0] = uVar61;
    auVar23._8_7_ = 0;
    auVar24._9_6_ = 0;
    auVar24._0_9_ = SUB159(auVar23 << 0x38,6);
    auVar25._10_5_ = 0;
    auVar25._0_10_ = SUB1510(auVar24 << 0x30,5);
    auVar26._11_4_ = 0;
    auVar26._0_11_ = SUB1511(auVar25 << 0x28,4);
    auVar27._12_3_ = 0;
    auVar27._0_12_ = SUB1512(auVar26 << 0x20,3);
    auVar14[1] = (char)uVar52;
    auVar14[0] = uVar63;
    auVar14._2_13_ = SUB1513(auVar27 << 0x18,2);
    auVar87._8_6_ = 0;
    auVar87._0_8_ = uVar37;
    auVar87[0xe] = uVar77;
    auVar87[0xf] = uVar78;
    auVar86._14_2_ = auVar87._14_2_;
    auVar86._8_5_ = 0;
    auVar86._0_8_ = uVar37;
    auVar86[0xd] = uVar77;
    auVar85._13_3_ = auVar86._13_3_;
    auVar85._8_4_ = 0;
    auVar85._0_8_ = uVar37;
    auVar85[0xc] = uVar79;
    auVar84._12_4_ = auVar85._12_4_;
    auVar84._8_3_ = 0;
    auVar84._0_8_ = uVar37;
    auVar84[0xb] = uVar79;
    auVar83._11_5_ = auVar84._11_5_;
    auVar83._8_2_ = 0;
    auVar83._0_8_ = uVar37;
    auVar83[10] = uVar76;
    auVar82._10_6_ = auVar83._10_6_;
    auVar82[8] = 0;
    auVar82._0_8_ = uVar37;
    auVar82[9] = uVar76;
    auVar81._9_7_ = auVar82._9_7_;
    auVar81[8] = uVar67;
    auVar81._0_8_ = uVar37;
    auVar30._1_8_ = auVar81._8_8_;
    auVar30[0] = uVar67;
    auVar30._9_7_ = 0;
    auVar29._10_6_ = 0;
    auVar29._0_10_ = SUB1610(auVar30 << 0x38,6);
    auVar28._11_5_ = 0;
    auVar28._0_11_ = SUB1611(auVar29 << 0x30,5);
    auVar80._4_12_ = SUB1612(auVar28 << 0x28,4);
    auVar80[3] = uVar63;
    auVar80[2] = uVar62;
    auVar80._0_2_ = (undefined2)((ulonglong)lVar50 >> 0x28);
    *(ulonglong *)(*param_1 + uVar42 + 1) =
         CONCAT44((uint)((ulonglong)(auVar14._0_8_ << 0x30) >> 0x20) | auVar80._0_4_ & 0xffff,
                  auVar68._0_4_ << 0x10 | auVar53._0_4_);
    auVar10[9] = uVar66;
    auVar10._0_9_ = (unkuint9)0;
    auVar10[10] = uVar66;
    auVar31._2_2_ = auVar10._9_2_;
    auVar31[1] = uVar65;
    auVar31[0] = uVar65;
    auVar31._4_7_ = 0;
    auVar32._5_6_ = 0;
    auVar32._0_5_ = SUB115(auVar31 << 0x38,6);
    auVar33._6_5_ = 0;
    auVar33._0_6_ = SUB116(auVar32 << 0x30,5);
    auVar35._1_7_ = SUB117(auVar33 << 0x28,4);
    auVar35[0] = uVar61;
    auVar35._8_3_ = 0;
    auVar13._2_9_ = SUB119(auVar35 << 0x18,2);
    auVar13._0_2_ = (short)(uVar52 >> 8);
    *(uint *)(*param_1 + uVar42 + 9) =
         (uint)CONCAT11(uVar64,uVar79) << 0x10 | auVar13._0_4_ & 0xffff;
    (*param_1)[uVar42 + 0xd] = uVar78;
    (*param_1)[uVar42 + 0xe] = bVar45;
  }
  return;
}

