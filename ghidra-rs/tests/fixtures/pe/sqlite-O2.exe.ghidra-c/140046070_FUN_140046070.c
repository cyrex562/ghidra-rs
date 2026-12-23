
ulonglong FUN_140046070(byte *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  short sVar2;
  short sVar3;
  short sVar4;
  short sVar5;
  short sVar6;
  short sVar7;
  short sVar8;
  short sVar9;
  short sVar10;
  short sVar11;
  short sVar12;
  short sVar13;
  short sVar14;
  short sVar15;
  short sVar16;
  short sVar17;
  short sVar18;
  short sVar19;
  short sVar20;
  short sVar21;
  short sVar22;
  short sVar23;
  short sVar24;
  short sVar25;
  short sVar26;
  short sVar27;
  short sVar28;
  short sVar29;
  short sVar30;
  short sVar31;
  short sVar32;
  short sVar33;
  undefined1 auVar34 [15];
  undefined1 auVar35 [15];
  undefined1 auVar36 [15];
  undefined1 auVar37 [15];
  undefined1 auVar38 [15];
  undefined1 auVar39 [15];
  undefined1 auVar40 [15];
  undefined1 auVar41 [15];
  undefined1 auVar42 [15];
  undefined1 auVar43 [15];
  undefined1 auVar44 [15];
  undefined1 auVar45 [15];
  undefined1 auVar46 [15];
  undefined1 auVar47 [15];
  undefined1 auVar48 [15];
  undefined1 auVar49 [15];
  undefined1 auVar50 [15];
  undefined1 auVar51 [15];
  undefined1 auVar52 [15];
  undefined1 auVar53 [15];
  undefined1 auVar54 [15];
  undefined1 auVar55 [15];
  undefined1 auVar56 [15];
  undefined1 auVar57 [15];
  undefined1 auVar58 [15];
  undefined1 auVar59 [15];
  undefined1 auVar60 [11];
  undefined1 auVar61 [15];
  undefined1 auVar62 [15];
  undefined1 auVar63 [15];
  undefined1 auVar64 [11];
  undefined1 auVar65 [15];
  undefined1 auVar66 [15];
  undefined1 auVar67 [15];
  undefined1 auVar68 [11];
  undefined1 auVar69 [15];
  uint uVar70;
  ulonglong uVar71;
  ulonglong uVar72;
  undefined1 (*pauVar73) [16];
  ulonglong uVar74;
  byte *pbVar75;
  ulonglong uVar76;
  ulonglong *puVar77;
  undefined1 auVar78 [11];
  undefined1 auVar79 [15];
  undefined1 auVar80 [16];
  undefined1 auVar81 [11];
  undefined1 auVar82 [15];
  undefined1 auVar83 [16];
  undefined1 auVar84 [16];
  undefined1 auVar85 [16];
  undefined1 auVar86 [16];
  undefined1 auStack_21 [8];
  undefined8 local_19;
  
  if (param_2 >> 0x38 != 0) {
    param_1[8] = (byte)param_2;
    param_1[7] = (byte)(param_2 >> 8) | 0x80;
    param_1[6] = (byte)(param_2 >> 0xf) | 0x80;
    param_1[5] = (byte)(param_2 >> 0x16) | 0x80;
    param_1[4] = (byte)(param_2 >> 0x1d) | 0x80;
    param_1[3] = (byte)(param_2 >> 0x24) | 0x80;
    param_1[2] = (byte)(param_2 >> 0x2b) | 0x80;
    param_1[1] = (byte)(param_2 >> 0x32) | 0x80;
    *param_1 = (byte)(param_2 >> 0x39) | 0x80;
    return 9;
  }
  uVar71 = 0;
  do {
    uVar74 = uVar71;
    auStack_21[uVar74 + 0xf] = (byte)param_2 | 0x80;
    uVar71 = uVar74 + 1;
    param_2 = param_2 >> 7;
  } while (param_2 != 0);
  local_19._7_1_ = local_19._7_1_ & 0x7f;
  uVar70 = (uint)uVar71;
  if (uVar70 < 8) {
    uVar72 = 0;
  }
  else {
    if (uVar70 < 0x20) {
      uVar76 = 0;
    }
    else {
      pauVar73 = (undefined1 (*) [16])(auStack_21 + uVar74);
      uVar72 = (ulonglong)(uVar70 & 0x7fffffe0);
      uVar74 = 0;
      do {
        auVar80 = pauVar73[-1];
        auVar83 = *pauVar73;
        auVar34[0xd] = 0;
        auVar34._0_13_ = auVar83._0_13_;
        auVar34[0xe] = auVar83[7];
        auVar37[0xc] = auVar83[6];
        auVar37._0_12_ = auVar83._0_12_;
        auVar37._13_2_ = auVar34._13_2_;
        auVar40[0xb] = 0;
        auVar40._0_11_ = auVar83._0_11_;
        auVar40._12_3_ = auVar37._12_3_;
        auVar43[10] = auVar83[5];
        auVar43._0_10_ = auVar83._0_10_;
        auVar43._11_4_ = auVar40._11_4_;
        auVar46[9] = 0;
        auVar46._0_9_ = auVar83._0_9_;
        auVar46._10_5_ = auVar43._10_5_;
        auVar49[8] = auVar83[4];
        auVar49._0_8_ = auVar83._0_8_;
        auVar49._9_6_ = auVar46._9_6_;
        auVar85[7] = 0;
        auVar85._0_7_ = auVar49._8_7_;
        auVar58._7_8_ = 0;
        auVar58._0_7_ = auVar49._8_7_;
        auVar59._1_8_ = SUB158(auVar58 << 0x40,7);
        auVar59[0] = auVar83[3];
        auVar59._9_6_ = 0;
        auVar60._1_10_ = SUB1510(auVar59 << 0x30,5);
        auVar60[0] = auVar83[2];
        auVar61._11_4_ = 0;
        auVar61._0_11_ = auVar60;
        auVar52[2] = auVar83[1];
        auVar52._0_2_ = auVar83._0_2_;
        auVar52._3_12_ = SUB1512(auVar61 << 0x20,3);
        auVar55._2_13_ = auVar52._2_13_;
        auVar55._0_2_ = auVar83._0_2_ & 0xff;
        auVar85._8_4_ = auVar55._0_4_;
        auVar85._12_4_ = auVar60._0_4_;
        auVar84 = pshuflw(auVar85,auVar85,0x1b);
        auVar85 = pshufhw(auVar84,auVar84,0x1b);
        auVar84[8] = auVar83[8];
        auVar84[9] = 0;
        auVar84[10] = auVar83[9];
        auVar81._0_10_ = (unkuint10)auVar83[0xc] << 0x40;
        auVar81[10] = auVar83[0xd];
        auVar82[0xb] = 0;
        auVar82._0_11_ = auVar81;
        auVar82[0xc] = auVar83[0xe];
        auVar82[0xd] = 0;
        auVar82[0xe] = auVar83[0xf];
        auVar84[3] = 0;
        auVar84._0_3_ = auVar81._8_3_;
        auVar84._4_3_ = auVar82._12_3_;
        auVar84[7] = 0;
        auVar84[0xb] = 0;
        auVar84._12_3_ = (int3)(CONCAT16(auVar83[0xb],(uint6)auVar83[10] << 0x20) >> 0x20);
        auVar84[0xf] = 0;
        auVar83 = pshuflw(auVar84,auVar84,0x1b);
        auVar84 = pshufhw(auVar83,auVar83,0x1b);
        sVar3 = auVar84._0_2_;
        sVar4 = auVar84._2_2_;
        sVar6 = auVar84._4_2_;
        sVar8 = auVar84._6_2_;
        sVar10 = auVar84._8_2_;
        sVar12 = auVar84._10_2_;
        sVar14 = auVar84._12_2_;
        sVar16 = auVar84._14_2_;
        sVar18 = auVar85._0_2_;
        sVar20 = auVar85._2_2_;
        sVar22 = auVar85._4_2_;
        sVar24 = auVar85._6_2_;
        sVar26 = auVar85._8_2_;
        sVar28 = auVar85._10_2_;
        sVar30 = auVar85._12_2_;
        sVar32 = auVar85._14_2_;
        auVar35[0xd] = 0;
        auVar35._0_13_ = auVar80._0_13_;
        auVar35[0xe] = auVar80[7];
        auVar38[0xc] = auVar80[6];
        auVar38._0_12_ = auVar80._0_12_;
        auVar38._13_2_ = auVar35._13_2_;
        auVar41[0xb] = 0;
        auVar41._0_11_ = auVar80._0_11_;
        auVar41._12_3_ = auVar38._12_3_;
        auVar44[10] = auVar80[5];
        auVar44._0_10_ = auVar80._0_10_;
        auVar44._11_4_ = auVar41._11_4_;
        auVar47[9] = 0;
        auVar47._0_9_ = auVar80._0_9_;
        auVar47._10_5_ = auVar44._10_5_;
        auVar50[8] = auVar80[4];
        auVar50._0_8_ = auVar80._0_8_;
        auVar50._9_6_ = auVar47._9_6_;
        auVar86[7] = 0;
        auVar86._0_7_ = auVar50._8_7_;
        auVar62._7_8_ = 0;
        auVar62._0_7_ = auVar50._8_7_;
        auVar63._1_8_ = SUB158(auVar62 << 0x40,7);
        auVar63[0] = auVar80[3];
        auVar63._9_6_ = 0;
        auVar64._1_10_ = SUB1510(auVar63 << 0x30,5);
        auVar64[0] = auVar80[2];
        auVar65._11_4_ = 0;
        auVar65._0_11_ = auVar64;
        auVar53[2] = auVar80[1];
        auVar53._0_2_ = auVar80._0_2_;
        auVar53._3_12_ = SUB1512(auVar65 << 0x20,3);
        auVar56._2_13_ = auVar53._2_13_;
        auVar56._0_2_ = auVar80._0_2_ & 0xff;
        auVar86._8_4_ = auVar56._0_4_;
        auVar86._12_4_ = auVar64._0_4_;
        auVar83 = pshuflw(auVar86,auVar86,0x1b);
        auVar86 = pshufhw(auVar83,auVar83,0x1b);
        auVar83[8] = auVar80[8];
        auVar83[9] = 0;
        auVar83[10] = auVar80[9];
        auVar78._0_10_ = (unkuint10)auVar80[0xc] << 0x40;
        auVar78[10] = auVar80[0xd];
        auVar79[0xb] = 0;
        auVar79._0_11_ = auVar78;
        auVar79[0xc] = auVar80[0xe];
        auVar79[0xd] = 0;
        auVar79[0xe] = auVar80[0xf];
        auVar83[3] = 0;
        auVar83._0_3_ = auVar78._8_3_;
        auVar83._4_3_ = auVar79._12_3_;
        auVar83[7] = 0;
        auVar83[0xb] = 0;
        auVar83._12_3_ = (int3)(CONCAT16(auVar80[0xb],(uint6)auVar80[10] << 0x20) >> 0x20);
        auVar83[0xf] = 0;
        auVar80 = pshuflw(auVar83,auVar83,0x1b);
        auVar80 = pshufhw(auVar80,auVar80,0x1b);
        sVar2 = auVar80._0_2_;
        sVar5 = auVar80._2_2_;
        sVar7 = auVar80._4_2_;
        sVar9 = auVar80._6_2_;
        sVar11 = auVar80._8_2_;
        sVar13 = auVar80._10_2_;
        sVar15 = auVar80._12_2_;
        sVar17 = auVar80._14_2_;
        sVar19 = auVar86._0_2_;
        sVar21 = auVar86._2_2_;
        sVar23 = auVar86._4_2_;
        sVar25 = auVar86._6_2_;
        sVar27 = auVar86._8_2_;
        sVar29 = auVar86._10_2_;
        sVar31 = auVar86._12_2_;
        sVar33 = auVar86._14_2_;
        pbVar75 = param_1 + uVar74;
        *pbVar75 = (0 < sVar3) * (sVar3 < 0x100) * auVar84[0] - (0xff < sVar3);
        pbVar75[1] = (0 < sVar4) * (sVar4 < 0x100) * auVar84[2] - (0xff < sVar4);
        pbVar75[2] = (0 < sVar6) * (sVar6 < 0x100) * auVar84[4] - (0xff < sVar6);
        pbVar75[3] = (0 < sVar8) * (sVar8 < 0x100) * auVar84[6] - (0xff < sVar8);
        pbVar75[4] = (0 < sVar10) * (sVar10 < 0x100) * auVar84[8] - (0xff < sVar10);
        pbVar75[5] = (0 < sVar12) * (sVar12 < 0x100) * auVar84[10] - (0xff < sVar12);
        pbVar75[6] = (0 < sVar14) * (sVar14 < 0x100) * auVar84[0xc] - (0xff < sVar14);
        pbVar75[7] = (0 < sVar16) * (sVar16 < 0x100) * auVar84[0xe] - (0xff < sVar16);
        pbVar75[8] = (0 < sVar18) * (sVar18 < 0x100) * auVar85[0] - (0xff < sVar18);
        pbVar75[9] = (0 < sVar20) * (sVar20 < 0x100) * auVar85[2] - (0xff < sVar20);
        pbVar75[10] = (0 < sVar22) * (sVar22 < 0x100) * auVar85[4] - (0xff < sVar22);
        pbVar75[0xb] = (0 < sVar24) * (sVar24 < 0x100) * auVar85[6] - (0xff < sVar24);
        pbVar75[0xc] = (0 < sVar26) * (sVar26 < 0x100) * auVar85[8] - (0xff < sVar26);
        pbVar75[0xd] = (0 < sVar28) * (sVar28 < 0x100) * auVar85[10] - (0xff < sVar28);
        pbVar75[0xe] = (0 < sVar30) * (sVar30 < 0x100) * auVar85[0xc] - (0xff < sVar30);
        pbVar75[0xf] = (0 < sVar32) * (sVar32 < 0x100) * auVar85[0xe] - (0xff < sVar32);
        pbVar75 = param_1 + uVar74 + 0x10;
        *pbVar75 = (0 < sVar2) * (sVar2 < 0x100) * auVar80[0] - (0xff < sVar2);
        pbVar75[1] = (0 < sVar5) * (sVar5 < 0x100) * auVar80[2] - (0xff < sVar5);
        pbVar75[2] = (0 < sVar7) * (sVar7 < 0x100) * auVar80[4] - (0xff < sVar7);
        pbVar75[3] = (0 < sVar9) * (sVar9 < 0x100) * auVar80[6] - (0xff < sVar9);
        pbVar75[4] = (0 < sVar11) * (sVar11 < 0x100) * auVar80[8] - (0xff < sVar11);
        pbVar75[5] = (0 < sVar13) * (sVar13 < 0x100) * auVar80[10] - (0xff < sVar13);
        pbVar75[6] = (0 < sVar15) * (sVar15 < 0x100) * auVar80[0xc] - (0xff < sVar15);
        pbVar75[7] = (0 < sVar17) * (sVar17 < 0x100) * auVar80[0xe] - (0xff < sVar17);
        pbVar75[8] = (0 < sVar19) * (sVar19 < 0x100) * auVar86[0] - (0xff < sVar19);
        pbVar75[9] = (0 < sVar21) * (sVar21 < 0x100) * auVar86[2] - (0xff < sVar21);
        pbVar75[10] = (0 < sVar23) * (sVar23 < 0x100) * auVar86[4] - (0xff < sVar23);
        pbVar75[0xb] = (0 < sVar25) * (sVar25 < 0x100) * auVar86[6] - (0xff < sVar25);
        pbVar75[0xc] = (0 < sVar27) * (sVar27 < 0x100) * auVar86[8] - (0xff < sVar27);
        pbVar75[0xd] = (0 < sVar29) * (sVar29 < 0x100) * auVar86[10] - (0xff < sVar29);
        pbVar75[0xe] = (0 < sVar31) * (sVar31 < 0x100) * auVar86[0xc] - (0xff < sVar31);
        pbVar75[0xf] = (0 < sVar33) * (sVar33 < 0x100) * auVar86[0xe] - (0xff < sVar33);
        uVar74 = uVar74 + 0x20;
        pauVar73 = pauVar73 + -2;
      } while ((uVar71 & 0xffffffffffffffe0) != uVar74);
      if (uVar71 == uVar72) {
        return uVar71;
      }
      uVar76 = uVar72;
      if ((uVar71 & 0x18) == 0) {
        uVar74 = (~uVar71 | 0x1f) + uVar71;
        goto LAB_140046254;
      }
    }
    uVar72 = (ulonglong)(uVar70 & 0x7ffffff8);
    uVar74 = ~(uVar71 & 0xfffffffffffffff8) + uVar71;
    puVar77 = (ulonglong *)(auStack_21 + (uVar71 - uVar76) + 7);
    do {
      uVar1 = *puVar77;
      auVar36._8_6_ = 0;
      auVar36._0_8_ = uVar1;
      auVar36[0xe] = (char)(uVar1 >> 0x38);
      auVar39._8_4_ = 0;
      auVar39._0_8_ = uVar1;
      auVar39[0xc] = (char)(uVar1 >> 0x30);
      auVar39._13_2_ = auVar36._13_2_;
      auVar42._8_4_ = 0;
      auVar42._0_8_ = uVar1;
      auVar42._12_3_ = auVar39._12_3_;
      auVar45._8_2_ = 0;
      auVar45._0_8_ = uVar1;
      auVar45[10] = (char)(uVar1 >> 0x28);
      auVar45._11_4_ = auVar42._11_4_;
      auVar48._8_2_ = 0;
      auVar48._0_8_ = uVar1;
      auVar48._10_5_ = auVar45._10_5_;
      auVar51[8] = (char)(uVar1 >> 0x20);
      auVar51._0_8_ = uVar1;
      auVar51._9_6_ = auVar48._9_6_;
      auVar80[7] = 0;
      auVar80._0_7_ = auVar51._8_7_;
      auVar66._7_8_ = 0;
      auVar66._0_7_ = auVar51._8_7_;
      auVar67._1_8_ = SUB158(auVar66 << 0x40,7);
      auVar67[0] = (char)(uVar1 >> 0x18);
      auVar67._9_6_ = 0;
      auVar68._1_10_ = SUB1510(auVar67 << 0x30,5);
      auVar68[0] = (char)(uVar1 >> 0x10);
      auVar69._11_4_ = 0;
      auVar69._0_11_ = auVar68;
      auVar54[2] = (char)(uVar1 >> 8);
      auVar54._0_2_ = (ushort)uVar1;
      auVar54._3_12_ = SUB1512(auVar69 << 0x20,3);
      auVar57._2_13_ = auVar54._2_13_;
      auVar57._0_2_ = (ushort)uVar1 & 0xff;
      auVar80._8_4_ = auVar57._0_4_;
      auVar80._12_4_ = auVar68._0_4_;
      auVar80 = pshuflw(auVar80,auVar80,0x1b);
      auVar80 = pshufhw(auVar80,auVar80,0x1b);
      sVar3 = auVar80._0_2_;
      sVar2 = auVar80._2_2_;
      sVar4 = auVar80._4_2_;
      sVar5 = auVar80._6_2_;
      sVar6 = auVar80._8_2_;
      sVar7 = auVar80._10_2_;
      sVar8 = auVar80._12_2_;
      sVar9 = auVar80._14_2_;
      *(ulonglong *)(param_1 + uVar76) =
           CONCAT17((0 < sVar9) * (sVar9 < 0x100) * auVar80[0xe] - (0xff < sVar9),
                    CONCAT16((0 < sVar8) * (sVar8 < 0x100) * auVar80[0xc] - (0xff < sVar8),
                             CONCAT15((0 < sVar7) * (sVar7 < 0x100) * auVar80[10] - (0xff < sVar7),
                                      CONCAT14((0 < sVar6) * (sVar6 < 0x100) * auVar80[8] -
                                               (0xff < sVar6),
                                               CONCAT13((0 < sVar5) * (sVar5 < 0x100) * auVar80[6] -
                                                        (0xff < sVar5),
                                                        CONCAT12((0 < sVar4) * (sVar4 < 0x100) *
                                                                 auVar80[4] - (0xff < sVar4),
                                                                 CONCAT11((0 < sVar2) *
                                                                          (sVar2 < 0x100) *
                                                                          auVar80[2] -
                                                                          (0xff < sVar2),
                                                                          (0 < sVar3) *
                                                                          (sVar3 < 0x100) *
                                                                          auVar80[0] -
                                                                          (0xff < sVar3))))))));
      uVar76 = uVar76 + 8;
      puVar77 = puVar77 + -1;
    } while ((uVar71 & 0xfffffffffffffff8) != uVar76);
    if (uVar71 == uVar72) {
      return uVar71;
    }
  }
LAB_140046254:
  pbVar75 = auStack_21 + uVar74 + 0xf;
  do {
    param_1[uVar72] = *pbVar75;
    uVar72 = uVar72 + 1;
    pbVar75 = pbVar75 + -1;
  } while (uVar71 != uVar72);
  return uVar71;
}

