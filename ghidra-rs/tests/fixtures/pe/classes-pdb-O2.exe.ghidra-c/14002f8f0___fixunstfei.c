
/* WARNING: Removing unreachable block (ram,0x00014002fadd) */

undefined1 __cdecl __fixunstfei(uchar *param_1,ulong64 param_2,float16 *param_3)

{
  short sVar1;
  ulonglong uVar2;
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
  undefined1 (*pauVar39) [16];
  float16 *pfVar40;
  uint uVar41;
  longlong lVar42;
  uint uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  undefined1 uVar55;
  undefined1 uVar56;
  undefined1 uVar57;
  undefined8 extraout_XMM0_Qa;
  undefined8 extraout_XMM0_Qa_00;
  ulonglong extraout_XMM0_Qa_01;
  undefined1 uVar58;
  ulonglong extraout_XMM0_Qb;
  ulonglong extraout_XMM0_Qb_00;
  longlong extraout_XMM0_Qb_01;
  undefined1 auVar54 [16];
  undefined1 auVar53 [16];
  undefined1 auVar52 [16];
  undefined1 auVar51 [16];
  undefined1 auVar50 [16];
  undefined1 auVar49 [16];
  undefined1 auVar48 [16];
  undefined1 auVar47 [16];
  undefined1 uVar59;
  undefined1 uVar60;
  undefined1 uVar61;
  undefined1 uVar70;
  undefined1 auVar69 [16];
  undefined1 auVar68 [16];
  undefined1 auVar67 [16];
  undefined1 auVar66 [16];
  undefined1 auVar65 [16];
  undefined1 auVar64 [16];
  undefined1 auVar63 [16];
  undefined1 auVar62 [16];
  undefined1 uVar71;
  uchar uVar72;
  undefined1 uVar73;
  undefined1 auVar81 [16];
  undefined1 auVar80 [16];
  undefined1 auVar79 [16];
  undefined1 auVar78 [16];
  undefined1 auVar77 [16];
  undefined1 auVar76 [16];
  undefined1 auVar75 [16];
  undefined1 auVar74 [16];
  undefined8 local_128;
  ulonglong uStack_120;
  undefined8 local_118;
  ulonglong uStack_110;
  undefined8 local_108;
  ulonglong uStack_100;
  undefined8 local_f8;
  ulonglong uStack_f0;
  undefined8 local_e8;
  ulonglong uStack_e0;
  undefined8 local_d8;
  ulonglong uStack_d0;
  undefined8 local_c8;
  ulonglong uStack_c0;
  undefined8 local_b8;
  ulonglong uStack_b0;
  
  if (param_2 == 0) {
    uVar41 = 1;
  }
  else {
    uVar36 = (short)(((uint)param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar36 != 0) {
      for (; uVar36 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar43 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar41 = 0x10;
    if (uVar43 < 0x10) {
      uVar41 = uVar43;
    }
  }
  uVar43 = (uint)param_2 & 7;
  local_128 = *(undefined8 *)param_3;
  uStack_120 = *(ulonglong *)((longlong)param_3 + 8);
  uVar41 = -uVar41 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((short)uVar43 == 0)
                              ) + uVar41) - 1 & 0xffff;
  uVar37 = (ulonglong)uVar41;
  uVar41 = uVar41 >> 2;
  if (uVar41 < 5) {
    uVar37 = (longlong)&switchD_14002f9ab::switchdataD_140060290 +
             (longlong)(int)(&switchD_14002f9ab::switchdataD_140060290)[uVar41];
    switch(uVar41) {
    case 1:
      local_f8 = local_128;
      uStack_f0 = uStack_120;
      uVar41 = __fixunstfsi((float16 *)&local_f8);
      uVar37 = (ulonglong)uVar41;
      *(uint *)param_1 = uVar41;
      break;
    case 2:
      local_108 = local_128;
      uStack_100 = uStack_120;
      uVar37 = __fixunstfdi((float16 *)&local_108);
      *(ulonglong *)param_1 = uVar37;
      break;
    case 3:
      local_118 = local_128;
      uStack_110 = uStack_120;
      __fixunstfti((ulong128 *)&local_118,(float16 *)(ulonglong)uVar43);
      *(undefined8 *)param_1 = extraout_XMM0_Qa_00;
      *(int *)(param_1 + 8) = (int)extraout_XMM0_Qb_00;
      uVar37 = extraout_XMM0_Qb_00;
      break;
    case 4:
      __fixunstfti((ulong128 *)&local_128,(float16 *)(ulonglong)uVar43);
      uVar37 = extraout_XMM0_Qb >> 0x20;
      *(undefined8 *)param_1 = extraout_XMM0_Qa;
      *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    }
  }
  else {
    pfVar40 = (float16 *)(uStack_120 >> 0x30);
    uVar41 = 0;
    uVar36 = (ushort)(uStack_120 >> 0x30);
    uStack_e0 = uStack_120;
    if ((uVar36 - 1 & 0x7fff) < 0x7ffe) {
      uVar43 = uVar36 & 0x7fff;
      pfVar40 = (float16 *)(ulonglong)uVar43;
      uVar41 = 0x406f;
      if (0x406f < uVar43) {
        uVar41 = uVar43;
      }
      uVar41 = uVar41 + 0x7fffbf91 & 0x7fffffff;
      if (0x406f < uVar43) {
        uStack_c0 = uStack_120 & 0x8000ffffffffffff | 0x3ffe000000000000;
        pfVar40 = (float16 *)0x406f000000000000;
        uStack_e0 = uStack_120 & 0x8000ffffffffffff | 0x406f000000000000;
        local_c8 = local_128;
        local_b8 = local_128;
        uStack_b0 = uStack_e0;
      }
    }
    local_e8 = local_128;
    local_d8 = local_128;
    uStack_d0 = uStack_120;
    __fixunstfti((ulong128 *)&local_e8,pfVar40);
    if (uVar37 == 0) {
      param_1 = (uchar *)0x1;
    }
    else {
      uVar43 = (uint)(uVar37 - 4);
      pauVar39 = (undefined1 (*) [16])param_1;
      if ((~uVar43 & 0x1c) != 0) {
        uVar44 = (ulonglong)(((uint)(uVar37 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar39 = 0;
          pauVar39 = (undefined1 (*) [16])(*pauVar39 + 4);
          uVar44 = uVar44 - 1;
        } while (uVar44 != 0);
      }
      if (0x1b < uVar43) {
        do {
          *pauVar39 = (undefined1  [16])0x0;
          pauVar39[1] = (undefined1  [16])0x0;
          pauVar39 = pauVar39 + 2;
        } while (pauVar39 != (undefined1 (*) [16])(param_1 + uVar37));
      }
    }
    uVar44 = (ulonglong)(uVar41 >> 3);
    bVar38 = (byte)uVar41 & 7;
    uVar45 = extraout_XMM0_Qb_01 << bVar38 | extraout_XMM0_Qa_01 >> 0x40 - bVar38;
    lVar42 = extraout_XMM0_Qa_01 << bVar38;
    uVar37 = (ulonglong)(extraout_XMM0_Qb_01 << bVar38) >> 0x30;
    if ((~uVar41 & 7) != 0) {
      uVar37 = (ulonglong)
               (byte)(-2 << bVar38 & param_1[uVar44 + 0xe] |
                     (byte)((ulonglong)(extraout_XMM0_Qb_01 << bVar38) >> 0x30));
    }
    uVar2 = uVar45 << 0x18;
    uVar3 = uVar45 << 8;
    uVar46 = uVar45 & 0xffffffffffffff;
    uVar4 = uVar45 << 0x28;
    uVar5 = uVar45 << 0x38;
    param_1[uVar44] = (byte)lVar42 | param_1[uVar44] & ~(-1 << bVar38);
    uVar61 = (undefined1)(uVar45 >> 8);
    uVar58 = (undefined1)uVar45;
    auVar54._8_6_ = 0;
    auVar54._0_8_ = uVar5;
    auVar54[0xe] = uVar58;
    auVar54[0xf] = uVar61;
    auVar53._14_2_ = auVar54._14_2_;
    auVar53._8_5_ = 0;
    auVar53._0_8_ = uVar5;
    auVar53[0xd] = uVar58;
    uVar57 = (undefined1)((ulonglong)lVar42 >> 0x38);
    auVar52._13_3_ = auVar53._13_3_;
    auVar52._8_4_ = 0;
    auVar52._0_8_ = uVar5;
    auVar52[0xc] = uVar57;
    auVar51._12_4_ = auVar52._12_4_;
    auVar51._8_3_ = 0;
    auVar51._0_8_ = uVar5;
    auVar51[0xb] = uVar57;
    uVar56 = (undefined1)((ulonglong)lVar42 >> 0x30);
    auVar50._11_5_ = auVar51._11_5_;
    auVar50._8_2_ = 0;
    auVar50._0_8_ = uVar5;
    auVar50[10] = uVar56;
    auVar49._10_6_ = auVar50._10_6_;
    auVar49[8] = 0;
    auVar49._0_8_ = uVar5;
    auVar49[9] = uVar56;
    uVar55 = (undefined1)((ulonglong)lVar42 >> 0x28);
    auVar48._9_7_ = auVar49._9_7_;
    auVar48[8] = uVar55;
    auVar48._0_8_ = uVar5;
    auVar17._1_8_ = auVar48._8_8_;
    auVar17[0] = uVar55;
    auVar17._9_7_ = 0;
    auVar16._10_6_ = 0;
    auVar16._0_10_ = SUB1610(auVar17 << 0x38,6);
    auVar15._11_5_ = 0;
    auVar15._0_11_ = SUB1611(auVar16 << 0x30,5);
    auVar34._12_2_ = 0;
    auVar34._0_12_ = SUB1612(auVar15 << 0x28,4);
    auVar47._0_2_ = (undefined2)((ulonglong)lVar42 >> 8);
    auVar47._2_14_ = auVar34 << 0x10;
    uVar73 = (undefined1)(uVar45 >> 0x18);
    uVar70 = (undefined1)(uVar45 >> 0x10);
    auVar69._8_6_ = 0;
    auVar69._0_8_ = uVar4;
    auVar69[0xe] = uVar70;
    auVar69[0xf] = uVar73;
    auVar68._14_2_ = auVar69._14_2_;
    auVar68._8_5_ = 0;
    auVar68._0_8_ = uVar4;
    auVar68[0xd] = uVar70;
    auVar67._13_3_ = auVar68._13_3_;
    auVar67._8_4_ = 0;
    auVar67._0_8_ = uVar4;
    auVar67[0xc] = uVar61;
    auVar66._12_4_ = auVar67._12_4_;
    auVar66._8_3_ = 0;
    auVar66._0_8_ = uVar4;
    auVar66[0xb] = uVar61;
    auVar65._11_5_ = auVar66._11_5_;
    auVar65._8_2_ = 0;
    auVar65._0_8_ = uVar4;
    auVar65[10] = uVar58;
    auVar64._10_6_ = auVar65._10_6_;
    auVar64[8] = 0;
    auVar64._0_8_ = uVar4;
    auVar64[9] = uVar58;
    auVar63._9_7_ = auVar64._9_7_;
    auVar63[8] = uVar57;
    auVar63._0_8_ = uVar4;
    auVar22._1_8_ = auVar63._8_8_;
    auVar22[0] = uVar57;
    auVar22._9_7_ = 0;
    auVar21._10_6_ = 0;
    auVar21._0_10_ = SUB1610(auVar22 << 0x38,6);
    auVar20._11_5_ = 0;
    auVar20._0_11_ = SUB1611(auVar21 << 0x30,5);
    auVar19._12_4_ = 0;
    auVar19._0_12_ = SUB1612(auVar20 << 0x28,4);
    auVar18._13_3_ = 0;
    auVar18._0_13_ = SUB1613(auVar19 << 0x20,3);
    auVar62._2_14_ = SUB1614(auVar18 << 0x18,2);
    auVar62._0_2_ = (undefined2)((ulonglong)lVar42 >> 0x18);
    uVar60 = (undefined1)(uVar46 >> 0x30);
    auVar6._8_5_ = 0;
    auVar6._0_8_ = uVar3;
    auVar6[0xd] = uVar60;
    auVar6[0xe] = (char)(uVar45 >> 0x30);
    uVar72 = (uchar)(uVar45 >> 0x28);
    auVar7._8_4_ = 0;
    auVar7._0_8_ = uVar3;
    auVar7[0xc] = uVar72;
    auVar7._13_2_ = auVar6._13_2_;
    uVar59 = (undefined1)(uVar46 >> 0x28);
    auVar8._8_3_ = 0;
    auVar8._0_8_ = uVar3;
    auVar8[0xb] = uVar59;
    auVar8._12_3_ = auVar7._12_3_;
    uVar71 = (undefined1)(uVar45 >> 0x20);
    auVar9._8_2_ = 0;
    auVar9._0_8_ = uVar3;
    auVar9[10] = uVar71;
    auVar9._11_4_ = auVar8._11_4_;
    uVar58 = (undefined1)(uVar46 >> 0x20);
    auVar11[8] = 0;
    auVar11._0_8_ = uVar3;
    auVar11[9] = uVar58;
    auVar11._10_5_ = auVar9._10_5_;
    auVar12[8] = uVar73;
    auVar12._0_8_ = uVar3;
    auVar12._9_6_ = auVar11._9_6_;
    uVar55 = (undefined1)(uVar46 >> 0x18);
    auVar23._1_7_ = auVar12._8_7_;
    auVar23[0] = uVar55;
    auVar23._8_7_ = 0;
    auVar24._9_6_ = 0;
    auVar24._0_9_ = SUB159(auVar23 << 0x38,6);
    auVar25._10_5_ = 0;
    auVar25._0_10_ = SUB1510(auVar24 << 0x30,5);
    auVar26._11_4_ = 0;
    auVar26._0_11_ = SUB1511(auVar25 << 0x28,4);
    auVar27._12_3_ = 0;
    auVar27._0_12_ = SUB1512(auVar26 << 0x20,3);
    auVar14[1] = (char)uVar46;
    auVar14[0] = uVar57;
    auVar14._2_13_ = SUB1513(auVar27 << 0x18,2);
    auVar81._8_6_ = 0;
    auVar81._0_8_ = uVar2;
    auVar81[0xe] = uVar71;
    auVar81[0xf] = uVar72;
    auVar80._14_2_ = auVar81._14_2_;
    auVar80._8_5_ = 0;
    auVar80._0_8_ = uVar2;
    auVar80[0xd] = uVar71;
    auVar79._13_3_ = auVar80._13_3_;
    auVar79._8_4_ = 0;
    auVar79._0_8_ = uVar2;
    auVar79[0xc] = uVar73;
    auVar78._12_4_ = auVar79._12_4_;
    auVar78._8_3_ = 0;
    auVar78._0_8_ = uVar2;
    auVar78[0xb] = uVar73;
    auVar77._11_5_ = auVar78._11_5_;
    auVar77._8_2_ = 0;
    auVar77._0_8_ = uVar2;
    auVar77[10] = uVar70;
    auVar76._10_6_ = auVar77._10_6_;
    auVar76[8] = 0;
    auVar76._0_8_ = uVar2;
    auVar76[9] = uVar70;
    auVar75._9_7_ = auVar76._9_7_;
    auVar75[8] = uVar61;
    auVar75._0_8_ = uVar2;
    auVar30._1_8_ = auVar75._8_8_;
    auVar30[0] = uVar61;
    auVar30._9_7_ = 0;
    auVar29._10_6_ = 0;
    auVar29._0_10_ = SUB1610(auVar30 << 0x38,6);
    auVar28._11_5_ = 0;
    auVar28._0_11_ = SUB1611(auVar29 << 0x30,5);
    auVar74._4_12_ = SUB1612(auVar28 << 0x28,4);
    auVar74[3] = uVar57;
    auVar74[2] = uVar56;
    auVar74._0_2_ = (undefined2)((ulonglong)lVar42 >> 0x28);
    *(ulonglong *)(param_1 + uVar44 + 1) =
         CONCAT44((uint)((ulonglong)(auVar14._0_8_ << 0x30) >> 0x20) | auVar74._0_4_ & 0xffff,
                  auVar62._0_4_ << 0x10 | auVar47._0_4_);
    auVar10[9] = uVar60;
    auVar10._0_9_ = (unkuint9)0;
    auVar10[10] = uVar60;
    auVar31._2_2_ = auVar10._9_2_;
    auVar31[1] = uVar59;
    auVar31[0] = uVar59;
    auVar31._4_7_ = 0;
    auVar32._5_6_ = 0;
    auVar32._0_5_ = SUB115(auVar31 << 0x38,6);
    auVar33._6_5_ = 0;
    auVar33._0_6_ = SUB116(auVar32 << 0x30,5);
    auVar35._1_7_ = SUB117(auVar33 << 0x28,4);
    auVar35[0] = uVar55;
    auVar35._8_3_ = 0;
    auVar13._2_9_ = SUB119(auVar35 << 0x18,2);
    auVar13._0_2_ = (short)(uVar46 >> 8);
    *(uint *)(param_1 + uVar44 + 9) = (uint)CONCAT11(uVar58,uVar73) << 0x10 | auVar13._0_4_ & 0xffff
    ;
    param_1[uVar44 + 0xd] = uVar72;
    param_1[uVar44 + 0xe] = (uchar)uVar37;
  }
  return (char)uVar37;
}

