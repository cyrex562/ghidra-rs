
/* WARNING: Removing unreachable block (ram,0x0001400245fd) */

void FUN_140024410(undefined1 (*param_1) [16],ulonglong param_2,ulonglong *param_3)

{
  short sVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 auVar5 [15];
  undefined1 auVar6 [15];
  undefined1 auVar7 [15];
  undefined1 auVar8 [15];
  undefined1 auVar9 [11];
  undefined1 auVar10 [15];
  undefined1 auVar11 [15];
  undefined1 auVar12 [11];
  undefined1 auVar13 [15];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [15];
  undefined1 auVar23 [15];
  undefined1 auVar24 [15];
  undefined1 auVar25 [15];
  undefined1 auVar26 [15];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [11];
  undefined1 auVar31 [11];
  undefined1 auVar32 [11];
  undefined1 auVar33 [14];
  undefined1 auVar34 [11];
  ushort uVar35;
  byte bVar36;
  undefined1 (*pauVar37) [16];
  uint uVar38;
  longlong lVar39;
  byte bVar40;
  uint uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  undefined1 uVar54;
  undefined1 uVar55;
  undefined1 uVar56;
  ulonglong uVar44;
  ulonglong uVar45;
  undefined1 uVar57;
  undefined4 extraout_XMM0_Dc;
  undefined8 extraout_XMM0_Qb;
  longlong extraout_XMM0_Qb_00;
  undefined1 auVar53 [16];
  undefined1 auVar52 [16];
  undefined1 auVar51 [16];
  undefined1 auVar50 [16];
  undefined1 auVar49 [16];
  undefined1 auVar48 [16];
  undefined1 auVar47 [16];
  undefined1 auVar46 [16];
  undefined1 uVar58;
  undefined1 uVar59;
  undefined1 uVar60;
  undefined1 uVar69;
  undefined1 auVar68 [16];
  undefined1 auVar67 [16];
  undefined1 auVar66 [16];
  undefined1 auVar65 [16];
  undefined1 auVar64 [16];
  undefined1 auVar63 [16];
  undefined1 auVar62 [16];
  undefined1 auVar61 [16];
  undefined1 uVar70;
  undefined1 uVar71;
  undefined1 uVar72;
  undefined1 auVar80 [16];
  undefined1 auVar79 [16];
  undefined1 auVar78 [16];
  undefined1 auVar77 [16];
  undefined1 auVar76 [16];
  undefined1 auVar75 [16];
  undefined1 auVar74 [16];
  undefined1 auVar73 [16];
  ulonglong local_128;
  ulonglong uStack_120;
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
  ulonglong uStack_b0;
  
  if (param_2 == 0) {
    uVar38 = 1;
  }
  else {
    uVar35 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar35 != 0) {
      for (; uVar35 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar41 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar38 = 0x10;
    if (uVar41 < 0x10) {
      uVar38 = uVar41;
    }
  }
  local_128 = *param_3;
  uStack_120 = param_3[1];
  uVar38 = -uVar38 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0)
                              ) + uVar38) - 1 & 0xffff;
  uVar44 = (ulonglong)uVar38;
  switch(uVar38 >> 2) {
  case 0:
    break;
  case 1:
    local_f8 = local_128;
    uStack_f0 = uStack_120;
    uVar44 = FUN_140024980(&local_f8);
    *(int *)*param_1 = (int)uVar44;
    break;
  case 2:
    local_108 = local_128;
    uStack_100 = uStack_120;
    uVar44 = FUN_140024900(&local_108);
    *(ulonglong *)*param_1 = uVar44;
    break;
  case 3:
    local_118 = local_128;
    uStack_110 = uStack_120;
    uVar44 = FUN_140024830(&local_118);
    *(ulonglong *)*param_1 = uVar44;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar44 = FUN_140024830(&local_128);
    *(ulonglong *)*param_1 = uVar44;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uVar38 = 0;
    uVar35 = (ushort)(uStack_120 >> 0x30);
    uStack_e0 = uStack_120;
    if ((uVar35 - 1 & 0x7fff) < 0x7ffe) {
      uVar41 = uVar35 & 0x7fff;
      uVar38 = 0x406f;
      if (0x406f < uVar41) {
        uVar38 = uVar41;
      }
      uVar38 = uVar38 + 0x7fffbf91 & 0x7fffffff;
      if (0x406f < uVar41) {
        uStack_c0 = uStack_120 & 0x8000ffffffffffff | 0x3ffe000000000000;
        uStack_e0 = uStack_120 & 0x8000ffffffffffff | 0x406f000000000000;
        local_c8 = local_128;
        local_b8 = local_128;
        uStack_b0 = uStack_e0;
      }
    }
    local_e8 = local_128;
    local_d8 = local_128;
    uStack_d0 = uStack_120;
    uVar45 = FUN_140024830(&local_e8);
    if (uVar44 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    else {
      uVar41 = (uint)(uVar44 - 4);
      pauVar37 = param_1;
      if ((~uVar41 & 0x1c) != 0) {
        uVar42 = (ulonglong)(((uint)(uVar44 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar37 = 0;
          pauVar37 = (undefined1 (*) [16])(*pauVar37 + 4);
          uVar42 = uVar42 - 1;
        } while (uVar42 != 0);
      }
      if (0x1b < uVar41) {
        do {
          *pauVar37 = (undefined1  [16])0x0;
          pauVar37[1] = (undefined1  [16])0x0;
          pauVar37 = pauVar37 + 2;
        } while (pauVar37 != (undefined1 (*) [16])(*param_1 + uVar44));
      }
    }
    uVar44 = (ulonglong)(uVar38 >> 3);
    bVar36 = (byte)uVar38 & 7;
    uVar42 = extraout_XMM0_Qb_00 << bVar36 | uVar45 >> 0x40 - bVar36;
    lVar39 = uVar45 << bVar36;
    bVar40 = (byte)((ulonglong)(extraout_XMM0_Qb_00 << bVar36) >> 0x30);
    if ((~uVar38 & 7) != 0) {
      bVar40 = -2 << bVar36 & (*param_1)[uVar44 + 0xe] | bVar40;
    }
    uVar45 = uVar42 << 0x18;
    uVar2 = uVar42 << 8;
    uVar43 = uVar42 & 0xffffffffffffff;
    uVar3 = uVar42 << 0x28;
    uVar4 = uVar42 << 0x38;
    (*param_1)[uVar44] = (byte)lVar39 | (*param_1)[uVar44] & ~(-1 << bVar36);
    uVar60 = (undefined1)(uVar42 >> 8);
    uVar57 = (undefined1)uVar42;
    auVar53._8_6_ = 0;
    auVar53._0_8_ = uVar4;
    auVar53[0xe] = uVar57;
    auVar53[0xf] = uVar60;
    auVar52._14_2_ = auVar53._14_2_;
    auVar52._8_5_ = 0;
    auVar52._0_8_ = uVar4;
    auVar52[0xd] = uVar57;
    uVar56 = (undefined1)((ulonglong)lVar39 >> 0x38);
    auVar51._13_3_ = auVar52._13_3_;
    auVar51._8_4_ = 0;
    auVar51._0_8_ = uVar4;
    auVar51[0xc] = uVar56;
    auVar50._12_4_ = auVar51._12_4_;
    auVar50._8_3_ = 0;
    auVar50._0_8_ = uVar4;
    auVar50[0xb] = uVar56;
    uVar55 = (undefined1)((ulonglong)lVar39 >> 0x30);
    auVar49._11_5_ = auVar50._11_5_;
    auVar49._8_2_ = 0;
    auVar49._0_8_ = uVar4;
    auVar49[10] = uVar55;
    auVar48._10_6_ = auVar49._10_6_;
    auVar48[8] = 0;
    auVar48._0_8_ = uVar4;
    auVar48[9] = uVar55;
    uVar54 = (undefined1)((ulonglong)lVar39 >> 0x28);
    auVar47._9_7_ = auVar48._9_7_;
    auVar47[8] = uVar54;
    auVar47._0_8_ = uVar4;
    auVar16._1_8_ = auVar47._8_8_;
    auVar16[0] = uVar54;
    auVar16._9_7_ = 0;
    auVar15._10_6_ = 0;
    auVar15._0_10_ = SUB1610(auVar16 << 0x38,6);
    auVar14._11_5_ = 0;
    auVar14._0_11_ = SUB1611(auVar15 << 0x30,5);
    auVar33._12_2_ = 0;
    auVar33._0_12_ = SUB1612(auVar14 << 0x28,4);
    auVar46._0_2_ = (undefined2)((ulonglong)lVar39 >> 8);
    auVar46._2_14_ = auVar33 << 0x10;
    uVar72 = (undefined1)(uVar42 >> 0x18);
    uVar69 = (undefined1)(uVar42 >> 0x10);
    auVar68._8_6_ = 0;
    auVar68._0_8_ = uVar3;
    auVar68[0xe] = uVar69;
    auVar68[0xf] = uVar72;
    auVar67._14_2_ = auVar68._14_2_;
    auVar67._8_5_ = 0;
    auVar67._0_8_ = uVar3;
    auVar67[0xd] = uVar69;
    auVar66._13_3_ = auVar67._13_3_;
    auVar66._8_4_ = 0;
    auVar66._0_8_ = uVar3;
    auVar66[0xc] = uVar60;
    auVar65._12_4_ = auVar66._12_4_;
    auVar65._8_3_ = 0;
    auVar65._0_8_ = uVar3;
    auVar65[0xb] = uVar60;
    auVar64._11_5_ = auVar65._11_5_;
    auVar64._8_2_ = 0;
    auVar64._0_8_ = uVar3;
    auVar64[10] = uVar57;
    auVar63._10_6_ = auVar64._10_6_;
    auVar63[8] = 0;
    auVar63._0_8_ = uVar3;
    auVar63[9] = uVar57;
    auVar62._9_7_ = auVar63._9_7_;
    auVar62[8] = uVar56;
    auVar62._0_8_ = uVar3;
    auVar21._1_8_ = auVar62._8_8_;
    auVar21[0] = uVar56;
    auVar21._9_7_ = 0;
    auVar20._10_6_ = 0;
    auVar20._0_10_ = SUB1610(auVar21 << 0x38,6);
    auVar19._11_5_ = 0;
    auVar19._0_11_ = SUB1611(auVar20 << 0x30,5);
    auVar18._12_4_ = 0;
    auVar18._0_12_ = SUB1612(auVar19 << 0x28,4);
    auVar17._13_3_ = 0;
    auVar17._0_13_ = SUB1613(auVar18 << 0x20,3);
    auVar61._2_14_ = SUB1614(auVar17 << 0x18,2);
    auVar61._0_2_ = (undefined2)((ulonglong)lVar39 >> 0x18);
    uVar59 = (undefined1)(uVar43 >> 0x30);
    auVar5._8_5_ = 0;
    auVar5._0_8_ = uVar2;
    auVar5[0xd] = uVar59;
    auVar5[0xe] = (char)(uVar42 >> 0x30);
    uVar71 = (undefined1)(uVar42 >> 0x28);
    auVar6._8_4_ = 0;
    auVar6._0_8_ = uVar2;
    auVar6[0xc] = uVar71;
    auVar6._13_2_ = auVar5._13_2_;
    uVar58 = (undefined1)(uVar43 >> 0x28);
    auVar7._8_3_ = 0;
    auVar7._0_8_ = uVar2;
    auVar7[0xb] = uVar58;
    auVar7._12_3_ = auVar6._12_3_;
    uVar70 = (undefined1)(uVar42 >> 0x20);
    auVar8._8_2_ = 0;
    auVar8._0_8_ = uVar2;
    auVar8[10] = uVar70;
    auVar8._11_4_ = auVar7._11_4_;
    uVar57 = (undefined1)(uVar43 >> 0x20);
    auVar10[8] = 0;
    auVar10._0_8_ = uVar2;
    auVar10[9] = uVar57;
    auVar10._10_5_ = auVar8._10_5_;
    auVar11[8] = uVar72;
    auVar11._0_8_ = uVar2;
    auVar11._9_6_ = auVar10._9_6_;
    uVar54 = (undefined1)(uVar43 >> 0x18);
    auVar22._1_7_ = auVar11._8_7_;
    auVar22[0] = uVar54;
    auVar22._8_7_ = 0;
    auVar23._9_6_ = 0;
    auVar23._0_9_ = SUB159(auVar22 << 0x38,6);
    auVar24._10_5_ = 0;
    auVar24._0_10_ = SUB1510(auVar23 << 0x30,5);
    auVar25._11_4_ = 0;
    auVar25._0_11_ = SUB1511(auVar24 << 0x28,4);
    auVar26._12_3_ = 0;
    auVar26._0_12_ = SUB1512(auVar25 << 0x20,3);
    auVar13[1] = (char)uVar43;
    auVar13[0] = uVar56;
    auVar13._2_13_ = SUB1513(auVar26 << 0x18,2);
    auVar80._8_6_ = 0;
    auVar80._0_8_ = uVar45;
    auVar80[0xe] = uVar70;
    auVar80[0xf] = uVar71;
    auVar79._14_2_ = auVar80._14_2_;
    auVar79._8_5_ = 0;
    auVar79._0_8_ = uVar45;
    auVar79[0xd] = uVar70;
    auVar78._13_3_ = auVar79._13_3_;
    auVar78._8_4_ = 0;
    auVar78._0_8_ = uVar45;
    auVar78[0xc] = uVar72;
    auVar77._12_4_ = auVar78._12_4_;
    auVar77._8_3_ = 0;
    auVar77._0_8_ = uVar45;
    auVar77[0xb] = uVar72;
    auVar76._11_5_ = auVar77._11_5_;
    auVar76._8_2_ = 0;
    auVar76._0_8_ = uVar45;
    auVar76[10] = uVar69;
    auVar75._10_6_ = auVar76._10_6_;
    auVar75[8] = 0;
    auVar75._0_8_ = uVar45;
    auVar75[9] = uVar69;
    auVar74._9_7_ = auVar75._9_7_;
    auVar74[8] = uVar60;
    auVar74._0_8_ = uVar45;
    auVar29._1_8_ = auVar74._8_8_;
    auVar29[0] = uVar60;
    auVar29._9_7_ = 0;
    auVar28._10_6_ = 0;
    auVar28._0_10_ = SUB1610(auVar29 << 0x38,6);
    auVar27._11_5_ = 0;
    auVar27._0_11_ = SUB1611(auVar28 << 0x30,5);
    auVar73._4_12_ = SUB1612(auVar27 << 0x28,4);
    auVar73[3] = uVar56;
    auVar73[2] = uVar55;
    auVar73._0_2_ = (undefined2)((ulonglong)lVar39 >> 0x28);
    *(ulonglong *)(*param_1 + uVar44 + 1) =
         CONCAT44((uint)((ulonglong)(auVar13._0_8_ << 0x30) >> 0x20) | auVar73._0_4_ & 0xffff,
                  auVar61._0_4_ << 0x10 | auVar46._0_4_);
    auVar9[9] = uVar59;
    auVar9._0_9_ = (unkuint9)0;
    auVar9[10] = uVar59;
    auVar30._2_2_ = auVar9._9_2_;
    auVar30[1] = uVar58;
    auVar30[0] = uVar58;
    auVar30._4_7_ = 0;
    auVar31._5_6_ = 0;
    auVar31._0_5_ = SUB115(auVar30 << 0x38,6);
    auVar32._6_5_ = 0;
    auVar32._0_6_ = SUB116(auVar31 << 0x30,5);
    auVar34._1_7_ = SUB117(auVar32 << 0x28,4);
    auVar34[0] = uVar54;
    auVar34._8_3_ = 0;
    auVar12._2_9_ = SUB119(auVar34 << 0x18,2);
    auVar12._0_2_ = (short)(uVar43 >> 8);
    *(uint *)(*param_1 + uVar44 + 9) =
         (uint)CONCAT11(uVar57,uVar72) << 0x10 | auVar12._0_4_ & 0xffff;
    (*param_1)[uVar44 + 0xd] = uVar71;
    (*param_1)[uVar44 + 0xe] = bVar40;
  }
  return;
}

