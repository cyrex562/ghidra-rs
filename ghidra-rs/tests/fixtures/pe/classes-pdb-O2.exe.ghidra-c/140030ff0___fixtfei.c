
undefined1 __cdecl __fixtfei(uchar *param_1,ulong64 param_2,float16 *param_3)

{
  short sVar1;
  longlong lVar2;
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
  uint *puVar36;
  ulonglong uVar37;
  byte bVar38;
  byte bVar39;
  int iVar40;
  ulonglong uVar41;
  uint uVar42;
  float16 *pfVar43;
  uint uVar44;
  byte bVar45;
  ulonglong uVar46;
  uint uVar47;
  undefined1 (*pauVar48) [16];
  longlong lVar49;
  uint uVar50;
  ulonglong uVar51;
  uint uVar52;
  undefined1 uVar61;
  undefined1 uVar62;
  undefined1 uVar63;
  undefined8 extraout_XMM0_Qa;
  undefined8 extraout_XMM0_Qa_00;
  ulonglong extraout_XMM0_Qa_01;
  ulonglong extraout_XMM0_Qb;
  uint *extraout_XMM0_Qb_00;
  ulonglong extraout_XMM0_Qb_01;
  undefined1 extraout_XMM0 [16];
  undefined1 uVar64;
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
  uchar uVar78;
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
    uVar35 = (short)(((uint)param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar35 != 0) {
      for (; uVar35 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar47 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar44 = 0x10;
    if (uVar47 < 0x10) {
      uVar44 = uVar47;
    }
  }
  uVar47 = (uint)param_2 & 7;
  local_118 = *(ulonglong *)param_3;
  uStack_110 = *(ulonglong *)((longlong)param_3 + 8);
  uVar44 = -uVar44 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((short)uVar47 == 0)
                              ) + uVar44) - 1 & 0xffff;
  uVar52 = uVar44 >> 2;
  puVar36 = &switchD_1400310ae::switchdataD_1400602f4;
  switch(uVar52) {
  case 0:
    break;
  case 1:
    local_e8 = local_118;
    uStack_e0 = uStack_110;
    uVar44 = __fixtfsi((float16 *)&local_e8);
    puVar36 = (uint *)(ulonglong)uVar44;
    *(uint *)param_1 = uVar44;
    break;
  case 2:
    local_f8 = local_118;
    uStack_f0 = uStack_110;
    puVar36 = (uint *)__fixtfdi((float16 *)&local_f8);
    *(uint **)param_1 = puVar36;
    break;
  case 3:
    local_108 = local_118;
    uStack_100 = uStack_110;
    __fixtfti((ulong128 *)&local_108,(float16 *)(ulonglong)uVar47);
    *(undefined8 *)param_1 = extraout_XMM0_Qa_00;
    *(int *)(param_1 + 8) = (int)extraout_XMM0_Qb_00;
    puVar36 = extraout_XMM0_Qb_00;
    break;
  case 4:
    __fixtfti((ulong128 *)&local_118,(float16 *)(ulonglong)uVar47);
    puVar36 = (uint *)(extraout_XMM0_Qb >> 0x20);
    *(undefined8 *)param_1 = extraout_XMM0_Qa;
    *(ulonglong *)(param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uVar35 = (ushort)(uStack_110 >> 0x30);
    uVar41 = local_118;
    if ((~uVar35 & 0x7fff) == 0) {
LAB_1400311f2:
      iVar40 = 0;
      uVar46 = uStack_110;
    }
    else if ((uStack_110 & 0x7fff000000000000) == 0) {
      if ((uStack_110 & 0xffffffffffff) == 0 && local_118 == 0) goto LAB_1400311f2;
      uVar41 = uStack_110 << 0x10 | local_118 >> 0x30;
      lVar49 = 0x3f;
      if (uVar41 != 0) {
        for (; uVar41 >> lVar49 == 0; lVar49 = lVar49 + -1) {
        }
      }
      lVar2 = 0x3f;
      if (local_118 << 0x10 != 0) {
        for (; (local_118 << 0x10) >> lVar2 == 0; lVar2 = lVar2 + -1) {
        }
      }
      uVar47 = (uint)lVar2 ^ 0x3f | 0x40;
      if (uVar41 != 0) {
        uVar47 = (uint)lVar49 ^ 0x3f;
      }
      bVar39 = (byte)(uVar47 + 1);
      bVar38 = bVar39 & 0x3f;
      uVar37 = local_118 << (bVar39 & 0x3f);
      uVar41 = uVar37;
      uVar46 = uStack_110 << bVar38 | local_118 >> 0x40 - bVar38;
      if ((uVar47 + 1 & 0x40) != 0) {
        uVar41 = 0;
        uVar46 = uVar37;
      }
      uVar46 = uVar46 & 0xffffffffffff;
      if (0x6e < (byte)uVar47) {
        uVar46 = 0;
        uVar41 = 0;
      }
      iVar40 = -0x3ffe - uVar47;
      uVar46 = uVar46 | uStack_110 & 0x8000000000000000 | 0x3ffe000000000000;
    }
    else {
      uVar46 = uStack_110 & 0x8000ffffffffffff | 0x3ffe000000000000;
      iVar40 = (uVar35 & 0x7fff) - 0x3ffe;
    }
    uVar42 = (uVar44 * 8 == iVar40) + 0x71;
    pfVar43 = (float16 *)(ulonglong)uVar42;
    uVar42 = iVar40 - uVar42;
    uVar47 = 0;
    local_c8 = local_118;
    uStack_c0 = uStack_110;
    if (0 < (int)uVar42) {
      local_b8 = uVar41;
      local_b0 = uVar46;
      ldexp__func_50((float16 *)&local_b8,pfVar43,(int)uVar46);
      local_118 = extraout_XMM0_Qa_01;
      uStack_110 = extraout_XMM0_Qb_01;
      uVar47 = uVar42;
    }
    local_d8 = local_118;
    uStack_d0 = uStack_110;
    __fixtfti((ulong128 *)&local_d8,pfVar43);
    uVar42 = uVar47 >> 5;
    if (uVar42 != 0) {
      uVar41 = (ulonglong)(uVar42 << 2) - 4;
      uVar50 = (uint)uVar41;
      pauVar48 = (undefined1 (*) [16])param_1;
      if ((~uVar50 & 0x1c) != 0) {
        uVar41 = (ulonglong)(((uint)(uVar41 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar48 = 0;
          pauVar48 = (undefined1 (*) [16])(*pauVar48 + 4);
          uVar41 = uVar41 - 1;
        } while (uVar41 != 0);
      }
      if (0x1b < uVar50) {
        do {
          *pauVar48 = (undefined1  [16])0x0;
          pauVar48[1] = (undefined1  [16])0x0;
          pauVar48 = pauVar48 + 2;
        } while (pauVar48 != (undefined1 (*) [16])(param_1 + (uVar42 << 2)));
      }
    }
    iVar40 = extraout_XMM0._12_4_ >> 0x11;
    bVar38 = (byte)uVar47;
    *(int *)(param_1 + (ulonglong)uVar42 * 4) = iVar40 << (bVar38 & 0x1f);
    if (uVar52 != uVar42 + 1) {
      uVar41 = (ulonglong)uVar42 * 4 + 4;
      do {
        *(int *)(param_1 + uVar41) = iVar40;
        uVar41 = uVar41 + 4;
      } while (uVar52 * 4 != uVar41);
    }
    if (uVar44 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar41 = extraout_XMM0._8_8_ & 0x3ffffffffffff;
    bVar39 = bVar38 & 7;
    uVar46 = uVar41 << bVar39 | extraout_XMM0._0_8_ >> 0x40 - bVar39;
    lVar49 = extraout_XMM0._0_8_ << bVar39;
    puVar36 = (uint *)(ulonglong)(uVar47 >> 3);
    bVar45 = (byte)((uVar41 << bVar39) >> 0x30);
    if (bVar39 != 6) {
      if ((uVar47 & 7) == 7) {
        param_1[(longlong)puVar36 + 0xf] =
             extraout_XMM0[0xf] >> 7 | param_1[(longlong)puVar36 + 0xf] & 0xfe;
      }
      else {
        bVar45 = -2 << (bVar38 + 1 & 7) & param_1[(longlong)puVar36 + 0xe] | bVar45;
      }
    }
    uVar41 = uVar46 << 0x18;
    uVar37 = uVar46 << 8;
    uVar3 = uVar46 << 0x28;
    uVar51 = uVar46 & 0xffffffffffffff;
    uVar4 = uVar46 << 0x38;
    param_1[(longlong)puVar36] = (byte)lVar49 | param_1[(longlong)puVar36] & ~(-1 << (bVar38 & 7));
    uVar67 = (undefined1)(uVar46 >> 8);
    uVar64 = (undefined1)uVar46;
    auVar60._8_6_ = 0;
    auVar60._0_8_ = uVar4;
    auVar60[0xe] = uVar64;
    auVar60[0xf] = uVar67;
    auVar59._14_2_ = auVar60._14_2_;
    auVar59._8_5_ = 0;
    auVar59._0_8_ = uVar4;
    auVar59[0xd] = uVar64;
    uVar63 = (undefined1)((ulonglong)lVar49 >> 0x38);
    auVar58._13_3_ = auVar59._13_3_;
    auVar58._8_4_ = 0;
    auVar58._0_8_ = uVar4;
    auVar58[0xc] = uVar63;
    auVar57._12_4_ = auVar58._12_4_;
    auVar57._8_3_ = 0;
    auVar57._0_8_ = uVar4;
    auVar57[0xb] = uVar63;
    uVar62 = (undefined1)((ulonglong)lVar49 >> 0x30);
    auVar56._11_5_ = auVar57._11_5_;
    auVar56._8_2_ = 0;
    auVar56._0_8_ = uVar4;
    auVar56[10] = uVar62;
    auVar55._10_6_ = auVar56._10_6_;
    auVar55[8] = 0;
    auVar55._0_8_ = uVar4;
    auVar55[9] = uVar62;
    uVar61 = (undefined1)((ulonglong)lVar49 >> 0x28);
    auVar54._9_7_ = auVar55._9_7_;
    auVar54[8] = uVar61;
    auVar54._0_8_ = uVar4;
    auVar16._1_8_ = auVar54._8_8_;
    auVar16[0] = uVar61;
    auVar16._9_7_ = 0;
    auVar15._10_6_ = 0;
    auVar15._0_10_ = SUB1610(auVar16 << 0x38,6);
    auVar14._11_5_ = 0;
    auVar14._0_11_ = SUB1611(auVar15 << 0x30,5);
    auVar33._12_2_ = 0;
    auVar33._0_12_ = SUB1612(auVar14 << 0x28,4);
    auVar53._0_2_ = (undefined2)((ulonglong)lVar49 >> 8);
    auVar53._2_14_ = auVar33 << 0x10;
    uVar79 = (undefined1)(uVar46 >> 0x18);
    uVar76 = (undefined1)(uVar46 >> 0x10);
    auVar75._8_6_ = 0;
    auVar75._0_8_ = uVar3;
    auVar75[0xe] = uVar76;
    auVar75[0xf] = uVar79;
    auVar74._14_2_ = auVar75._14_2_;
    auVar74._8_5_ = 0;
    auVar74._0_8_ = uVar3;
    auVar74[0xd] = uVar76;
    auVar73._13_3_ = auVar74._13_3_;
    auVar73._8_4_ = 0;
    auVar73._0_8_ = uVar3;
    auVar73[0xc] = uVar67;
    auVar72._12_4_ = auVar73._12_4_;
    auVar72._8_3_ = 0;
    auVar72._0_8_ = uVar3;
    auVar72[0xb] = uVar67;
    auVar71._11_5_ = auVar72._11_5_;
    auVar71._8_2_ = 0;
    auVar71._0_8_ = uVar3;
    auVar71[10] = uVar64;
    auVar70._10_6_ = auVar71._10_6_;
    auVar70[8] = 0;
    auVar70._0_8_ = uVar3;
    auVar70[9] = uVar64;
    auVar69._9_7_ = auVar70._9_7_;
    auVar69[8] = uVar63;
    auVar69._0_8_ = uVar3;
    auVar21._1_8_ = auVar69._8_8_;
    auVar21[0] = uVar63;
    auVar21._9_7_ = 0;
    auVar20._10_6_ = 0;
    auVar20._0_10_ = SUB1610(auVar21 << 0x38,6);
    auVar19._11_5_ = 0;
    auVar19._0_11_ = SUB1611(auVar20 << 0x30,5);
    auVar18._12_4_ = 0;
    auVar18._0_12_ = SUB1612(auVar19 << 0x28,4);
    auVar17._13_3_ = 0;
    auVar17._0_13_ = SUB1613(auVar18 << 0x20,3);
    auVar68._2_14_ = SUB1614(auVar17 << 0x18,2);
    auVar68._0_2_ = (undefined2)((ulonglong)lVar49 >> 0x18);
    uVar66 = (undefined1)(uVar51 >> 0x30);
    auVar5._8_5_ = 0;
    auVar5._0_8_ = uVar37;
    auVar5[0xd] = uVar66;
    auVar5[0xe] = (char)(uVar46 >> 0x30);
    uVar78 = (uchar)(uVar46 >> 0x28);
    auVar6._8_4_ = 0;
    auVar6._0_8_ = uVar37;
    auVar6[0xc] = uVar78;
    auVar6._13_2_ = auVar5._13_2_;
    uVar65 = (undefined1)(uVar51 >> 0x28);
    auVar7._8_3_ = 0;
    auVar7._0_8_ = uVar37;
    auVar7[0xb] = uVar65;
    auVar7._12_3_ = auVar6._12_3_;
    uVar77 = (undefined1)(uVar46 >> 0x20);
    auVar8._8_2_ = 0;
    auVar8._0_8_ = uVar37;
    auVar8[10] = uVar77;
    auVar8._11_4_ = auVar7._11_4_;
    uVar64 = (undefined1)(uVar51 >> 0x20);
    auVar10[8] = 0;
    auVar10._0_8_ = uVar37;
    auVar10[9] = uVar64;
    auVar10._10_5_ = auVar8._10_5_;
    auVar11[8] = uVar79;
    auVar11._0_8_ = uVar37;
    auVar11._9_6_ = auVar10._9_6_;
    uVar61 = (undefined1)(uVar51 >> 0x18);
    auVar22._1_7_ = auVar11._8_7_;
    auVar22[0] = uVar61;
    auVar22._8_7_ = 0;
    auVar23._9_6_ = 0;
    auVar23._0_9_ = SUB159(auVar22 << 0x38,6);
    auVar24._10_5_ = 0;
    auVar24._0_10_ = SUB1510(auVar23 << 0x30,5);
    auVar25._11_4_ = 0;
    auVar25._0_11_ = SUB1511(auVar24 << 0x28,4);
    auVar26._12_3_ = 0;
    auVar26._0_12_ = SUB1512(auVar25 << 0x20,3);
    auVar13[1] = (char)uVar51;
    auVar13[0] = uVar63;
    auVar13._2_13_ = SUB1513(auVar26 << 0x18,2);
    auVar87._8_6_ = 0;
    auVar87._0_8_ = uVar41;
    auVar87[0xe] = uVar77;
    auVar87[0xf] = uVar78;
    auVar86._14_2_ = auVar87._14_2_;
    auVar86._8_5_ = 0;
    auVar86._0_8_ = uVar41;
    auVar86[0xd] = uVar77;
    auVar85._13_3_ = auVar86._13_3_;
    auVar85._8_4_ = 0;
    auVar85._0_8_ = uVar41;
    auVar85[0xc] = uVar79;
    auVar84._12_4_ = auVar85._12_4_;
    auVar84._8_3_ = 0;
    auVar84._0_8_ = uVar41;
    auVar84[0xb] = uVar79;
    auVar83._11_5_ = auVar84._11_5_;
    auVar83._8_2_ = 0;
    auVar83._0_8_ = uVar41;
    auVar83[10] = uVar76;
    auVar82._10_6_ = auVar83._10_6_;
    auVar82[8] = 0;
    auVar82._0_8_ = uVar41;
    auVar82[9] = uVar76;
    auVar81._9_7_ = auVar82._9_7_;
    auVar81[8] = uVar67;
    auVar81._0_8_ = uVar41;
    auVar29._1_8_ = auVar81._8_8_;
    auVar29[0] = uVar67;
    auVar29._9_7_ = 0;
    auVar28._10_6_ = 0;
    auVar28._0_10_ = SUB1610(auVar29 << 0x38,6);
    auVar27._11_5_ = 0;
    auVar27._0_11_ = SUB1611(auVar28 << 0x30,5);
    auVar80._4_12_ = SUB1612(auVar27 << 0x28,4);
    auVar80[3] = uVar63;
    auVar80[2] = uVar62;
    auVar80._0_2_ = (undefined2)((ulonglong)lVar49 >> 0x28);
    *(ulonglong *)(param_1 + (longlong)puVar36 + 1) =
         CONCAT44((uint)((ulonglong)(auVar13._0_8_ << 0x30) >> 0x20) | auVar80._0_4_ & 0xffff,
                  auVar68._0_4_ << 0x10 | auVar53._0_4_);
    auVar9[9] = uVar66;
    auVar9._0_9_ = (unkuint9)0;
    auVar9[10] = uVar66;
    auVar30._2_2_ = auVar9._9_2_;
    auVar30[1] = uVar65;
    auVar30[0] = uVar65;
    auVar30._4_7_ = 0;
    auVar31._5_6_ = 0;
    auVar31._0_5_ = SUB115(auVar30 << 0x38,6);
    auVar32._6_5_ = 0;
    auVar32._0_6_ = SUB116(auVar31 << 0x30,5);
    auVar34._1_7_ = SUB117(auVar32 << 0x28,4);
    auVar34[0] = uVar61;
    auVar34._8_3_ = 0;
    auVar12._2_9_ = SUB119(auVar34 << 0x18,2);
    auVar12._0_2_ = (short)(uVar51 >> 8);
    *(uint *)(param_1 + (longlong)puVar36 + 9) =
         (uint)CONCAT11(uVar64,uVar79) << 0x10 | auVar12._0_4_ & 0xffff;
    param_1[(longlong)puVar36 + 0xd] = uVar78;
    param_1[(longlong)puVar36 + 0xe] = bVar45;
  }
  return (char)puVar36;
}

