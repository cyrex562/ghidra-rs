
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi __cdecl
__mulhc3(float2 param_1,float2 param_2,float2 param_3,float2 param_4)

{
  undefined1 auVar1 [12];
  undefined1 auVar2 [12];
  undefined1 auVar3 [12];
  undefined1 auVar4 [16];
  undefined1 auVar5 [12];
  float2 fVar6;
  float2 fVar7;
  float2 fVar8;
  undefined4 extraout_EAX;
  undefined4 uVar9;
  int iVar10;
  ushort uVar11;
  float2 fVar12;
  undefined4 uVar16;
  undefined4 uVar17;
  undefined2 uVar18;
  undefined2 uVar19;
  undefined4 uVar20;
  undefined1 auVar15 [16];
  undefined1 auVar14 [16];
  undefined1 auVar13 [16];
  ushort uVar21;
  undefined1 auVar22 [16];
  undefined1 auVar24 [16];
  undefined1 auVar23 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  float fVar27;
  float fVar28;
  float fVar29;
  float fVar30;
  float fVar31;
  float fVar32;
  float2 local_140;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi local_124;
  float2 local_110;
  float2 local_100;
  float2 local_e0;
  float2 local_60;
  undefined2 uStack_5e;
  float2 local_50;
  undefined2 uStack_4e;
  undefined2 uStack_4c;
  undefined2 uStack_4a;
  float2 local_40;
  
  fVar27 = __extendhfsf2(param_2);
  fVar28 = __extendhfsf2(param_1);
  fVar29 = __extendhfsf2(param_4);
  fVar30 = __extendhfsf2(param_3);
  uVar16 = 0;
  uVar20 = 0;
  fVar31 = fVar30;
  __truncsfhf2(fVar28 * fVar29);
  local_40 = SUB42(fVar31,0);
  uVar17 = 0;
  fVar32 = fVar27 * fVar29;
  __truncsfhf2(fVar27 * fVar30);
  fVar28 = fVar28 * fVar30;
  uVar18 = 0;
  fVar30 = fVar28;
  __truncsfhf2(fVar27 * fVar29);
  uVar19 = 0;
  __truncsfhf2(fVar28);
  fVar12 = SUB42(fVar28,0);
  fVar27 = __extendhfsf2(fVar12);
  local_60 = SUB42(fVar30,0);
  fVar29 = __extendhfsf2(local_60);
  fVar27 = fVar27 - fVar29;
  __truncsfhf2(fVar27);
  local_50 = SUB42(fVar32,0);
  local_110 = SUB42(fVar27,0);
  fVar27 = __extendhfsf2(local_50);
  fVar29 = __extendhfsf2(local_40);
  fVar27 = fVar27 + fVar29;
  __truncsfhf2(fVar27);
  local_e0 = SUB42(fVar27,0);
  fVar27 = __extendhfsf2(local_110);
  fVar29 = __extendhfsf2(local_e0);
  if (!NAN(fVar27) || !NAN(fVar29)) goto LAB_0042329f;
  if (ABS(param_1) == FLOAT_UNKNOWN) {
    uVar21 = 0x3c00;
LAB_00422d26:
    uVar11 = 0x3c00;
    param_1 = (float2)((ushort)param_1 & 0x8000 | uVar21);
    if (ABS(param_2) != FLOAT_UNKNOWN) {
      uVar11 = 0;
    }
    param_2 = (float2)((ushort)param_2 & 0x8000 | uVar11);
    fVar27 = __extendhfsf2(param_3);
    fVar6 = (float2)((ushort)param_3 & 0x8000);
    if (!NAN(fVar27)) {
      fVar6 = param_3;
    }
    fVar27 = __extendhfsf2(param_4);
    uVar9 = CONCAT31((int3)((uint)extraout_EAX >> 8),1);
    param_3 = fVar6;
    if (NAN(fVar27)) {
      param_4 = (float2)((ushort)param_4 & 0x8000);
    }
  }
  else {
    uVar21 = 0;
    if (ABS(param_2) == FLOAT_UNKNOWN) goto LAB_00422d26;
    uVar9 = 0;
  }
  fVar6 = param_2;
  if (ABS(param_3) == FLOAT_UNKNOWN) {
    uVar21 = 0x3c00;
LAB_00422e4b:
    uVar11 = 0x3c00;
    fVar8 = (float2)((ushort)param_3 & 0x8000 | uVar21);
    if (ABS(param_4) != FLOAT_UNKNOWN) {
      uVar11 = 0;
    }
    param_4 = (float2)((ushort)param_4 & 0x8000 | uVar11);
    fVar31 = __extendhfsf2(param_1);
    fVar7 = (float2)((ushort)param_1 & 0x8000);
    if (!NAN(fVar31)) {
      fVar7 = param_1;
    }
    fVar31 = __extendhfsf2(param_2);
    if (NAN(fVar31)) {
      fVar6 = (float2)((ushort)param_2 & 0x8000);
    }
  }
  else {
    uVar21 = 0;
    if (ABS(param_4) == FLOAT_UNKNOWN) goto LAB_00422e4b;
    fVar8 = param_3;
    fVar7 = param_1;
    if ((char)uVar9 == '\0') {
      auVar1._8_4_ = uVar20;
      auVar1._0_8_ = CONCAT44(uVar16,fVar31);
      uStack_5e = (undefined2)((uint)fVar30 >> 0x10);
      auVar2._4_8_ = (longlong)
                     (((unkuint10)(uint6)(((unkuint10)CONCAT22(uVar18,uVar19) << 0x30) >> 0x20) <<
                      0x20) >> 0x10);
      auVar2._2_2_ = uStack_5e;
      auVar2._0_2_ = (short)((uint)fVar28 >> 0x10);
      auVar22._0_8_ = auVar2._0_8_ << 0x20;
      uStack_4e = (undefined2)((uint)fVar32 >> 0x10);
      uStack_4c = (undefined2)uVar17;
      uStack_4a = (undefined2)((uint)uVar17 >> 0x10);
      auVar15._12_2_ = (short)((uint)uVar16 >> 0x10);
      auVar15._0_12_ = auVar1;
      auVar15._14_2_ = uStack_4a;
      auVar14._12_4_ = auVar15._12_4_;
      auVar14._0_10_ = auVar1._0_10_;
      auVar14._10_2_ = uStack_4c;
      auVar13._10_6_ = auVar14._10_6_;
      auVar13._8_2_ = (short)uVar16;
      auVar13._0_8_ = CONCAT44(uVar16,fVar31);
      auVar3._4_8_ = auVar13._8_8_;
      auVar3._2_2_ = uStack_4e;
      auVar3._0_2_ = (short)((uint)fVar31 >> 0x10);
      auVar22._8_4_ = auVar2._0_4_;
      auVar22._12_4_ = auVar3._0_4_;
      auVar4._4_8_ = auVar22._8_8_;
      auVar4._0_4_ = CONCAT22(local_50,local_40);
      auVar4._12_4_ = 0;
      auVar24._0_12_ = SUB1612(auVar4 << 0x20,0);
      auVar24._12_2_ = local_50;
      auVar24._14_2_ = local_50;
      auVar23._12_4_ = auVar24._12_4_;
      auVar23._0_10_ = SUB1610(auVar4 << 0x20,0);
      auVar23._10_2_ = local_40;
      auVar5._4_2_ = local_40;
      auVar5._0_4_ = CONCAT22(local_50,local_40);
      auVar5._6_6_ = auVar23._10_6_;
      auVar25._8_8_ = auVar5._4_8_;
      auVar25._6_2_ = local_60;
      auVar25._4_2_ = local_60;
      auVar25._2_2_ = fVar12;
      auVar25._0_2_ = fVar12;
      auVar25 = auVar25 & _DAT_00438a50;
      auVar26._0_2_ = -(ushort)(auVar25._0_2_ == 0x7c00);
      auVar26._2_2_ = -(ushort)(auVar25._2_2_ == 0x7c00);
      auVar26._4_2_ = -(ushort)(auVar25._4_2_ == 0x7c00);
      auVar26._6_2_ = -(ushort)(auVar25._6_2_ == 0x7c00);
      auVar26._8_2_ = -(ushort)(auVar25._8_2_ == 0x7c00);
      auVar26._10_2_ = -(ushort)(auVar25._10_2_ == 0x7c00);
      auVar26._12_2_ = -(ushort)(auVar25._12_2_ == 0x7c00);
      auVar26._14_2_ = -(ushort)(auVar25._14_2_ == 0x7c00);
      iVar10 = movmskps(uVar9,auVar26);
      if (iVar10 == 0) goto LAB_0042329f;
      fVar31 = __extendhfsf2(param_1);
      fVar7 = (float2)((ushort)param_1 & 0x8000);
      if (!NAN(fVar31)) {
        fVar7 = param_1;
      }
      fVar31 = __extendhfsf2(param_2);
      fVar6 = (float2)((ushort)param_2 & 0x8000);
      if (!NAN(fVar31)) {
        fVar6 = param_2;
      }
      fVar31 = __extendhfsf2(param_3);
      fVar8 = (float2)((ushort)param_3 & 0x8000);
      if (!NAN(fVar31)) {
        fVar8 = param_3;
      }
      fVar31 = __extendhfsf2(param_4);
      if (NAN(fVar31)) {
        param_4 = (float2)((ushort)param_4 & 0x8000);
      }
    }
  }
  fVar30 = __extendhfsf2(fVar7);
  fVar27 = __extendhfsf2(fVar8);
  fVar31 = fVar30 * fVar27;
  __truncsfhf2(fVar31);
  local_110 = SUB42(fVar31,0);
  fVar29 = __extendhfsf2(param_4);
  fVar28 = __extendhfsf2(fVar6);
  fVar31 = fVar28 * fVar29;
  __truncsfhf2(fVar31);
  fVar32 = __extendhfsf2(local_110);
  local_100 = SUB42(fVar31,0);
  fVar31 = __extendhfsf2(local_100);
  fVar32 = fVar32 - fVar31;
  __truncsfhf2(fVar32);
  fVar31 = __extendhfsf2(SUB42(fVar32,0));
  fVar31 = fVar31 * INFINITY;
  __truncsfhf2(fVar31);
  local_110 = SUB42(fVar31,0);
  fVar30 = fVar30 * fVar29;
  __truncsfhf2(fVar30);
  fVar28 = fVar28 * fVar27;
  __truncsfhf2(fVar28);
  fVar31 = __extendhfsf2(SUB42(fVar28,0));
  local_140 = SUB42(fVar30,0);
  fVar32 = __extendhfsf2(local_140);
  fVar31 = fVar31 + fVar32;
  __truncsfhf2(fVar31);
  fVar31 = __extendhfsf2(SUB42(fVar31,0));
  fVar31 = fVar31 * INFINITY;
  __truncsfhf2(fVar31);
  local_e0 = SUB42(fVar31,0);
LAB_0042329f:
  local_124.imag = local_e0;
  local_124.real = local_110;
  return local_124;
}

