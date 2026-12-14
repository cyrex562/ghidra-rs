
void log10_f128(f128 x)

{
  ulonglong uVar1;
  bool bVar2;
  bool bVar3;
  int iVar4;
  bool bVar5;
  undefined1 b [16];
  undefined1 b_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  undefined1 b_06 [16];
  undefined1 b_07 [16];
  undefined1 b_08 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_09;
  compiler_rt_f128__struct_0_Abi__struct_1 b_10;
  compiler_rt_f128__struct_0_Abi__struct_1 b_11;
  undefined1 b_12 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_13;
  undefined1 b_14 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_15;
  undefined1 b_16 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_17;
  compiler_rt_f128__struct_0_Abi__struct_1 b_18;
  compiler_rt_f128__struct_0_Abi__struct_1 b_19;
  undefined1 b_20 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_21;
  undefined1 b_22 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_23;
  undefined1 b_24 [16];
  undefined1 b_25 [16];
  undefined1 b_26 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_27;
  undefined1 b_28 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_29;
  undefined1 b_30 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_31;
  undefined1 b_32 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_33;
  undefined1 b_34 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_35;
  undefined1 b_36 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_37;
  compiler_rt_f128__struct_0_Abi__struct_1 b_38;
  compiler_rt_f128__struct_0_Abi__struct_1 b_39;
  undefined1 b_40 [16];
  undefined1 b_41 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_42;
  compiler_rt_f128__struct_0_Abi__struct_1 b_43;
  undefined1 b_44 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_45;
  undefined1 b_46 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_47;
  compiler_rt_f128__struct_0_Abi__struct_1 b_48;
  compiler_rt_f128__struct_0_Abi__struct_1 b_49;
  compiler_rt_f128__struct_0_Abi__struct_1 b_50;
  undefined1 b_51 [16];
  undefined1 b_52 [16];
  undefined1 b_53 [16];
  undefined1 b_54 [16];
  undefined1 b_55 [16];
  undefined1 b_56 [16];
  undefined1 b_57 [16];
  undefined4 uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  undefined4 uVar10;
  uint *puVar11;
  int *piVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  double dVar32;
  undefined1 a [16];
  undefined1 a_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  undefined1 x_00 [16];
  undefined1 a_06 [16];
  undefined1 a_07 [16];
  undefined1 a_08 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_09;
  compiler_rt_f128__struct_0_Abi__struct_1 a_10;
  compiler_rt_f128__struct_0_Abi__struct_1 a_11;
  undefined1 a_12 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_13;
  undefined1 a_14 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_15;
  undefined1 a_16 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_17;
  compiler_rt_f128__struct_0_Abi__struct_1 a_18;
  compiler_rt_f128__struct_0_Abi__struct_1 a_19;
  undefined1 a_20 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_21;
  undefined1 a_22 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_23;
  undefined1 a_24 [16];
  undefined1 a_25 [16];
  undefined1 a_26 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_27;
  undefined1 a_28 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_29;
  undefined1 a_30 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_31;
  undefined1 a_32 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_33;
  undefined1 a_34 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_35;
  undefined1 a_36 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_37;
  compiler_rt_f128__struct_0_Abi__struct_1 a_38;
  compiler_rt_f128__struct_0_Abi__struct_1 a_39;
  undefined1 a_40 [16];
  undefined1 a_41 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_42;
  compiler_rt_f128__struct_0_Abi__struct_1 a_43;
  undefined1 a_44 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_45;
  undefined1 a_46 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_47;
  compiler_rt_f128__struct_0_Abi__struct_1 a_48;
  compiler_rt_f128__struct_0_Abi__struct_1 a_49;
  compiler_rt_f128__struct_0_Abi__struct_1 a_50;
  undefined1 a_51 [16];
  undefined1 a_52 [16];
  undefined1 a_53 [16];
  undefined1 a_54 [16];
  undefined1 a_55 [16];
  undefined1 a_56 [16];
  undefined1 a_57 [16];
  i32 in_stack_fffffa48;
  undefined4 in_stack_fffffa4c;
  undefined4 in_stack_fffffa50;
  undefined4 in_stack_fffffa54;
  uint local_538;
  uint local_514 [120];
  undefined4 local_334;
  undefined4 local_32c;
  uint local_328;
  uint local_324;
  uint local_320;
  uint local_31c;
  uint local_318;
  uint local_314;
  uint local_310;
  uint local_30c;
  u64 local_308;
  undefined4 local_300;
  undefined4 local_2fc;
  uint local_2f8;
  uint local_2f4;
  uint local_2f0;
  uint local_2ec;
  uint local_2e8;
  uint local_2e4;
  uint local_2e0;
  uint local_2dc;
  uint local_2d8;
  uint local_2d4;
  uint local_2d0;
  uint local_2cc;
  uint local_2c8;
  uint local_2c4;
  uint local_2c0;
  uint local_2bc;
  uint local_2b8;
  uint local_2b4;
  uint local_2b0;
  uint local_2ac;
  uint local_2a8;
  uint local_2a4;
  uint local_2a0;
  uint local_29c;
  u64 local_298;
  undefined4 local_290;
  undefined4 local_28c;
  uint local_288;
  uint local_284;
  uint local_280;
  uint local_27c;
  int local_278;
  longlong local_274;
  uint local_26c;
  uint local_268;
  undefined4 local_264;
  undefined4 local_260;
  undefined4 local_25c;
  uint local_258;
  uint local_254;
  uint local_250;
  uint local_24c;
  uint local_248;
  uint local_244;
  uint local_240;
  uint local_23c;
  uint local_238;
  undefined4 local_234;
  undefined4 local_230;
  undefined4 local_22c;
  uint local_228;
  uint local_224;
  uint local_220;
  uint local_21c;
  uint local_218;
  uint local_214;
  uint local_210;
  uint local_20c;
  uint local_208;
  undefined4 local_204;
  undefined4 local_200;
  undefined4 local_1fc;
  uint local_1f8;
  uint local_1f4;
  uint local_1f0;
  uint local_1ec;
  uint local_1e8;
  uint local_1e4;
  uint local_1e0;
  uint local_1dc;
  uint local_1d8;
  uint local_1d4;
  uint local_1d0;
  uint local_1cc;
  uint local_1c8;
  uint local_1c4;
  uint local_1c0;
  uint local_1bc;
  uint local_1b8;
  uint local_1b4;
  uint local_1b0;
  uint local_1ac;
  uint local_1a8;
  uint local_1a4;
  uint local_1a0;
  uint local_19c;
  uint local_198;
  uint local_194;
  uint local_190;
  uint local_18c;
  uint local_188;
  uint local_184;
  uint local_180;
  uint local_17c;
  uint local_178;
  uint local_174;
  uint local_170;
  uint local_16c;
  uint local_168;
  undefined8 local_164;
  uint local_15c;
  uint local_158;
  undefined4 local_154;
  undefined4 local_150;
  undefined4 local_14c;
  uint local_148;
  uint local_144;
  uint local_140;
  uint local_13c;
  uint local_138;
  uint local_134;
  uint local_130;
  uint local_12c;
  uint local_128;
  uint local_124;
  uint local_120;
  uint local_11c;
  uint local_118;
  uint local_114;
  uint local_110;
  uint local_10c;
  uint local_108;
  uint local_104;
  uint local_100;
  uint local_fc;
  uint local_f8;
  uint local_f4;
  uint local_f0;
  uint local_ec;
  uint local_e8;
  uint local_e4;
  uint local_e0;
  uint local_dc;
  uint local_d8;
  undefined4 local_d4;
  undefined4 local_d0;
  uint local_cc;
  uint local_c8;
  uint local_c4;
  uint local_c0;
  uint local_bc;
  uint local_b8;
  uint local_b4;
  uint local_b0;
  uint local_ac;
  uint local_a8;
  undefined4 local_a4;
  uint local_a0;
  uint local_9c;
  uint local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  uint local_88;
  undefined4 local_84;
  uint local_80;
  uint local_7c;
  uint local_78;
  uint local_74;
  uint local_70;
  uint local_6c;
  uint local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  uint local_58;
  uint local_54;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  a_16._4_4_ = SUB164((undefined1  [16])x >> 0x20,0);
  puVar11 = SUB164(x,0);
  local_4c = a_16._4_4_[3];
  uVar30 = a_16._4_4_[2];
  uVar29 = a_16._4_4_[1];
  uVar31 = *a_16._4_4_;
                    /* Unresolved local var: u128 remove_sign@[???] */
  uVar20 = local_4c & 0x7fffffff;
  if ((~local_4c & 0x7fff0000) == 0) {
    bVar2 = uVar20 >> 0x10 < 0x7fff;
    if (uVar30 == 0 && uVar20 == 0x7fff0000) {
      bVar2 = uVar29 == 0 && uVar31 == 0;
    }
    if (!bVar2) {
      local_514[0x73] = 0;
      local_514[0x76] = 0x7fff8000;
      local_514[0x75] = 0;
      local_514[0x74] = 0;
      goto LAB_0004b6d4;
    }
    uVar23 = uVar29;
    if (uVar29 == 0) {
      uVar23 = uVar31;
    }
    bVar2 = 0x7fff0000 < uVar20;
    if ((uVar20 ^ 0x7fff0000) == 0) {
      bVar2 = uVar30 != 0;
    }
    if (uVar30 == 0 && (uVar20 ^ 0x7fff0000) == 0) {
      bVar2 = uVar23 != 0;
    }
    if (bVar2) {
      piVar12 = &__anon_973094272;
    }
    else if (uVar30 == 0 && local_4c == 0x7fff0000 || 0x7ffeffff < (int)local_4c) {
      piVar12 = &__anon_973094277;
      if ((uVar31 == 0 && uVar30 == 0) && (uVar29 == 0 && local_4c == 0x7fff0000)) {
        piVar12 = &__anon_973094274;
      }
    }
    else {
      piVar12 = &__anon_973094276;
    }
    if (((piVar12[1] & 1U) != 0) && (*piVar12 == 0)) {
      local_514[0x76] = a_16._4_4_[3];
      local_514[0x75] = a_16._4_4_[2];
      local_514[0x74] = a_16._4_4_[1];
      local_514[0x73] = *a_16._4_4_;
      goto LAB_0004b6d4;
    }
  }
  else {
    uVar23 = uVar29;
    if (uVar29 == 0) {
      uVar23 = uVar31;
    }
    bVar2 = 0x7fff0000 < uVar20;
    if ((uVar20 ^ 0x7fff0000) == 0) {
      bVar2 = uVar30 != 0;
    }
    if (uVar30 == 0 && (uVar20 ^ 0x7fff0000) == 0) {
      bVar2 = uVar23 != 0;
    }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    if (bVar2) goto LAB_0004b440;
  }
  if ((uVar31 == 0 && uVar30 == 0) && (uVar29 == 0 && uVar20 == 0)) {
    a_16._4_4_ = &__anon_973094274;
  }
  else {
    if (-1 < (int)local_4c) {
LAB_0004b440:
      local_514[0x76] = 0;
      local_514[0x75] = 0;
      local_514[0x74] = 0;
      local_514[0x73] = 0;
      uVar23 = uVar29;
      if (uVar29 == 0) {
        uVar23 = uVar31;
      }
      bVar2 = 0x7fff0000 < uVar20;
      if ((uVar20 ^ 0x7fff0000) == 0) {
        bVar2 = uVar30 != 0;
      }
      if (uVar30 == 0 && (uVar20 ^ 0x7fff0000) == 0) {
        bVar2 = uVar23 != 0;
      }
      if (!bVar2) {
        uVar20 = local_4c ^ 0x3ffee0fa;
        bVar2 = 0x3ce5e31f < uVar29;
        if ((uVar29 ^ 0x3ce5e31f) == 0) {
          bVar2 = 0xe0609358 < uVar31;
        }
        bVar3 = 0x3ffee0fa < (int)local_4c;
        if (uVar20 == 0) {
          bVar3 = 0xbfbc702a < uVar30;
        }
        if ((uVar30 ^ 0xbfbc702a) == 0 && uVar20 == 0) {
          bVar3 = bVar2;
        }
        if (bVar3) {
          a_16._4_4_ = &__anon_973094276;
        }
        else {
          a_16._4_4_ = &__anon_973094277;
          if ((uVar31 == 0xe0609358 && (uVar30 ^ 0xbfbc702a) == 0) &&
              ((uVar29 ^ 0x3ce5e31f) == 0 && uVar20 == 0)) {
            a_16._4_4_ = &__anon_973094274;
          }
        }
        if ((~a_16._4_4_[1] & 1 | *a_16._4_4_ & 0x80000000) == 0x80000000) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
          uVar20 = local_4c ^ 0x3fff1082;
          bVar2 = uVar29 < 0xd7d5b1a0;
          if ((uVar29 ^ 0xd7d5b1a0) == 0) {
            bVar2 = uVar31 < 0x19e225ca;
          }
          bVar3 = (int)local_4c < 0x3fff1082;
          if (uVar20 == 0) {
            bVar3 = uVar30 < 0xb577d34e;
          }
          if ((uVar30 ^ 0xb577d34e) == 0 && uVar20 == 0) {
            bVar3 = bVar2;
          }
          if (bVar3) {
            a_16._4_4_ = &__anon_973094276;
          }
          else {
            a_16._4_4_ = &__anon_973094277;
            if ((uVar31 == 0x19e225ca && (uVar30 ^ 0xb577d34e) == 0) &&
                ((uVar29 ^ 0xd7d5b1a0) == 0 && uVar20 == 0)) {
              a_16._4_4_ = &__anon_973094274;
            }
          }
          if ((~a_16._4_4_[1] & 1 | *a_16._4_4_ & 0x80000000) == 0x80000000) {
                    /* Unresolved local var: f128 g@[DW_OP_breg29(sp): +656]
                       Unresolved local var: f128 uv@[DW_OP_breg29(sp): +816]
                       Unresolved local var: f128 f@[???]
                       Unresolved local var: f128 u@[???]
                       Unresolved local var: f128 v@[???]
                       Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p17@[???]
                       Unresolved local var: f64 p15@[???]
                       Unresolved local var: f128 p13@[???]
                       Unresolved local var: f128 p11@[???]
                       Unresolved local var: f128 p9@[???]
                       Unresolved local var: f128 p7@[???]
                       Unresolved local var: f128 p5@[???]
                       Unresolved local var: f128 q_hi@[???]
                       Unresolved local var: f128 q_lo@[???]
                       Unresolved local var: f128 f_hi@[???]
                       Unresolved local var: f128 f_lo@[???]
                       Unresolved local var: f128 u_hi@[???]
                       Unresolved local var: f128 t_hi@[???]
                       Unresolved local var: f128 y_hi@[???]
                       Unresolved local var: f128 t_lo@[???]
                       Unresolved local var: f128 y_lo@[???] */
            a._0_4_ = &local_38;
            a._4_4_ = &local_58;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
            local_40 = 0;
            local_3c = 0xbfff0000;
            local_44 = 0;
            local_48 = 0;
            b._4_4_ = in_stack_fffffa4c;
            b._0_4_ = in_stack_fffffa48;
            b._8_4_ = in_stack_fffffa50;
            b._12_4_ = in_stack_fffffa54;
            uVar1 = CONCAT44(uVar30,&local_48) ^ 0xb577d34e00000000;
            a._8_8_ = uVar1;
            uVar6 = (undefined4)(uVar1 >> 0x20);
            local_58 = uVar31;
            local_54 = uVar29;
            local_50 = uVar30;
            add_f128((f128)a,(f128)b);
            uVar23 = local_2c;
            uVar31 = local_30;
            uVar30 = local_34;
            uVar29 = local_38;
            a_00._0_4_ = &local_38;
            a_00._4_4_ = &local_58;
            a_00._8_4_ = &local_48;
            local_50 = 0;
            local_4c = 0x40000000;
            local_54 = 0;
            local_58 = 0;
            local_3c = local_2c;
            local_40 = local_30;
            local_44 = local_34;
            local_48 = local_38;
            b_00._4_4_ = in_stack_fffffa4c;
            b_00._0_4_ = in_stack_fffffa48;
            b_00._8_4_ = in_stack_fffffa50;
            b_00._12_4_ = in_stack_fffffa54;
            a_00._12_4_ = uVar6;
            add_f128((f128)a_00,(f128)b_00);
            local_31c = local_2c;
            local_320 = local_30;
            local_324 = local_34;
            local_328 = local_38;
            a_01.lo._0_4_ = local_514 + 0x77;
            b_01.hi._0_4_ = local_38;
            b_01.lo = 0x3fff000000000000;
            b_01.hi._4_4_ = local_34;
            a_01.lo._4_4_ = local_30;
            a_01.hi = 0;
            __divtf3(a_01,b_01);
            local_30c = uVar23;
            local_310 = uVar31;
            local_314 = uVar30;
            local_318 = uVar29;
            a_02.lo._0_4_ = &local_308;
            b_02.hi._0_4_ = uVar29;
            b_02.lo = 0x4000000000000000;
            b_02.hi._4_4_ = uVar30;
            a_02.lo._4_4_ = &__DT_MIPS_BASE_ADDRESS;
            a_02.hi = 0;
            __multf3(a_02,b_02);
            a_03.lo._0_4_ = &local_2f8;
            b_03.lo._4_4_ = local_2fc;
            b_03.lo._0_4_ = local_300;
            b_03.hi._0_4_ = local_514[0x77];
            b_03.hi._4_4_ = local_334;
            a_03.lo._4_4_ = local_32c;
            a_03.hi = local_308;
            uVar6 = local_32c;
            __multf3(a_03,b_03);
            a_04.lo._0_4_ = &local_2c8;
            local_2dc = local_2ec;
            local_2e0 = local_2f0;
            local_2e4 = local_2f4;
            local_2e8 = local_2f8;
            local_2cc = local_2ec;
            local_2d0 = local_2f0;
            local_2d4 = local_2f4;
            local_2d8 = local_2f8;
            a_04.hi._4_4_ = local_2f4;
            a_04.hi._0_4_ = local_2f8;
            b_04.lo._4_4_ = local_2ec;
            b_04.lo._0_4_ = local_2f0;
            b_04.hi._0_4_ = local_2f8;
            b_04.hi._4_4_ = local_2f4;
            a_04.lo._4_4_ = uVar6;
            __multf3(a_04,b_04);
            local_2ac = local_2ec;
            local_2b0 = local_2f0;
            local_2b4 = local_2f4;
            local_2b8 = local_2f8;
            a_05.lo._0_4_ = &local_298;
            local_29c = local_2bc;
            local_2a0 = local_2c0;
            local_2a4 = local_2c4;
            local_2a8 = local_2c8;
            a_05.hi._4_4_ = local_2f4;
            a_05.hi._0_4_ = local_2f8;
            b_05.lo._4_4_ = local_2ec;
            b_05.lo._0_4_ = local_2f0;
            b_05.hi._0_4_ = local_2c8;
            b_05.hi._4_4_ = local_2c4;
            a_05.lo._4_4_ = uVar6;
            __multf3(a_05,b_05);
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
            uVar20 = local_2bc & 0x7fffffff;
            if (uVar20 + 0xc3ff0000 < uVar20 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
              uVar7 = local_2c4 & 0xfffffff ^ 0x8000000;
              uVar20 = local_2c4 >> 0x1c | local_2c0 << 4;
              bVar2 = 0x8000000 < (local_2c4 & 0xfffffff);
              if (uVar7 == 0) {
                bVar2 = local_2c8 != 0;
              }
              uVar13 = local_2bc << 4 | local_2c0 >> 0x1c;
              if (bVar2) {
                uVar13 = uVar13 + (uVar20 + 1 == 0) + 0x40000000;
                uVar20 = uVar20 + 1;
              }
              else {
                uVar13 = uVar13 + 0x40000000;
                if (local_2c8 == 0 && uVar7 == 0) {
                  uVar7 = uVar20 + (local_2c4 >> 0x1c & 1);
                  uVar13 = uVar13 + (uVar7 < uVar20);
                  uVar20 = uVar7;
                }
              }
            }
            else {
              uVar7 = local_2c4;
              if (local_2c4 == 0) {
                uVar7 = local_2c8;
              }
              bVar2 = 0x7fff0000 < uVar20;
              if ((uVar20 ^ 0x7fff0000) == 0) {
                bVar2 = local_2c0 != 0;
              }
              if (local_2c0 == 0 && (uVar20 ^ 0x7fff0000) == 0) {
                bVar2 = uVar7 != 0;
              }
              if (bVar2) {
                uVar20 = local_2c4 >> 0x1c | local_2c0 << 4;
                uVar13 = (local_2bc & 0x7fff) << 4 | local_2c0 >> 0x1c | 0x7ff80000;
              }
              else {
                uVar7 = uVar20 >> 0x10;
                if (local_2c0 == 0xffffffff && uVar20 == 0x43feffff || uVar7 < 0x43ff) {
                  uVar20 = 0;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 shift@[???] */
                  uVar18 = 0x3c01 - uVar7;
                  uVar13 = 0;
                  if (uVar18 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
                    uVar7 = uVar7 - 1;
                    local_514[0x6f] = local_2c8;
                    local_514[0x70] = local_2c4;
                    local_514[0x71] = local_2c0;
                    local_514[0x6e] = 0;
                    local_514[0x6d] = 0;
                    local_514[0x6c] = 0;
                    local_514[0x6b] = 0;
                    local_514[0x72] = local_2bc & 0xffff | 0x10000;
                    local_514[99] = local_2c8;
                    local_514[100] = local_2c4;
                    local_514[0x65] = local_2c0;
                    local_514[0x66] = local_514[0x72];
                    local_514[0x6a] = 0;
                    iVar17 = -(uVar7 >> 3 & 0xc);
                    local_514[0x69] = 0;
                    local_514[0x68] = 0;
                    local_514[0x67] = 0;
                    uVar20 = uVar18 >> 3 & 0xc;
                    uVar21 = *(uint *)((int)local_514 + uVar20 + 0x194);
                    uVar14 = *(uint *)((int)local_514 + iVar17 + 0x1c0) |
                             *(uint *)((int)local_514 + iVar17 + 0x1c4) |
                             *(uint *)((int)local_514 + iVar17 + 0x1bc);
                    uVar27 = *(uint *)((int)local_514 + uVar20 + 400);
                    uVar13 = *(uint *)((int)local_514 + uVar20 + 0x198);
                    uVar8 = *(uint *)((int)local_514 + uVar20 + 0x18c) >> (uVar18 & 0x1f);
                    uVar20 = uVar18 & 0x1f ^ 0x1f;
                    iVar19 = (uVar27 << 1) << uVar20;
                    bVar3 = (uVar14 | *(uint *)((int)local_514 + iVar17 + 0x1c8)) << (uVar7 & 0x1f)
                            == 0;
                    bVar5 = (uVar14 >> 1) >> (uVar7 & 0x1f ^ 0x1f) == 0;
                    uVar14 = uVar21 >> (uVar18 & 0x1f) | (uVar13 << 1) << uVar20;
                    uVar20 = uVar27 >> (uVar18 & 0x1f) | (uVar21 << 1) << uVar20;
                    uVar13 = (uVar13 >> (uVar18 & 0x1f)) << 4 | uVar14 >> 0x1c;
                    uVar7 = uVar20 >> 0x1c;
                    uVar20 = uVar20 & 0xfffffff;
                    uVar18 = uVar20 ^ 0x8000000;
                    bVar2 = uVar20 >> 0x1b == 0;
                    if (uVar18 == 0) {
                      bVar2 = (uVar8 == 0 && iVar19 == 0) && (bVar3 && bVar5);
                    }
                    uVar20 = uVar7 | uVar14 << 4;
                    if (bVar2) {
                      if (((uVar8 == 0 && iVar19 == 0) && (bVar3 && bVar5)) && uVar18 == 0) {
                        uVar7 = uVar7 & 1;
                        uVar20 = uVar7 + uVar20;
                        uVar13 = uVar13 + (uVar20 < uVar7);
                      }
                    }
                    else {
                      uVar20 = uVar20 + 1;
                      uVar13 = uVar13 + (uVar20 == 0);
                    }
                  }
                }
                else {
                  uVar20 = 0;
                  uVar13 = 0x7ff00000;
                }
              }
            }
            dVar32 = (double)CONCAT44(uVar13 | local_2bc & 0x80000000,uVar20);
            dVar32 = (dVar32 * 8.757839894876786e-08 + 3.898090687230025e-07) * dVar32 +
                     1.7671487851436388e-06;
            uVar7 = (uint)((ulonglong)dVar32 >> 0x20);
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
            uVar20 = uVar7 & 0x7fffffff;
            iVar17 = SUB84(dVar32,0);
            if (uVar20 - 0x100000 >> 0x15 < 0x3ff) {
              local_26c = (uVar20 >> 4) + 0x3c000000;
              local_274 = (longlong)dVar32 << 0x1c;
              iVar17 = 0;
            }
            else if (uVar20 >> 0x14 < 0x7ff) {
              if (iVar17 == 0 && ((ulonglong)dVar32 & 0x7fffffff00000000) == 0) {
                iVar17 = 0;
                local_274 = 0;
                local_26c = 0;
              }
              else {
                    /* Unresolved local var: u32 resultExponent@[???] */
                local_514[0x5f] = iVar17;
                local_514[0x60] = uVar20;
                local_514[0x62] = 0;
                local_514[0x61] = 0;
                local_514[0x5e] = 0;
                local_514[0x5d] = 0;
                local_514[0x5c] = 0;
                local_514[0x5b] = 0;
                iVar19 = LZCOUNT(iVar17) + 0x20;
                if (((ulonglong)dVar32 & 0x7fffffff00000000) != 0) {
                  iVar19 = LZCOUNT(uVar20);
                }
                uVar18 = iVar19 + 0x31;
                uVar13 = uVar18 & 0x1f ^ 0x1f;
                iVar4 = -(uVar18 >> 3 & 0xc);
                uVar8 = *(uint *)((int)local_514 + iVar4 + 0x17c);
                uVar20 = *(uint *)((int)local_514 + iVar4 + 0x180);
                uVar14 = *(uint *)((int)local_514 + iVar4 + 0x184);
                iVar17 = uVar8 << (uVar18 & 0x1f);
                local_274 = CONCAT44(uVar14 << (uVar18 & 0x1f) | (uVar20 >> 1) >> uVar13,
                                     uVar20 << (uVar18 & 0x1f) | (uVar8 >> 1) >> uVar13);
                local_26c = (0x3c01 - (iVar19 + 0x75U & 0x7f)) * 0x10000 |
                            (*(int *)((int)local_514 + iVar4 + 0x188) << (uVar18 & 0x1f) |
                            (uVar14 >> 1) >> uVar13) ^ 0x10000;
              }
            }
            else {
              local_26c = uVar20 >> 4 | 0x7fff0000;
              iVar17 = 0;
              local_274 = (longlong)dVar32 << 0x1c;
            }
            uVar6 = (undefined4)local_274;
            local_280 = local_2c0;
            local_288 = local_2c8;
            local_27c = local_2bc;
            local_284 = local_2c4;
            a_27.lo._0_4_ = &local_268;
            local_26c = local_26c | uVar7 & 0x80000000;
            b_27.lo._4_4_ = local_2bc;
            b_27.lo._0_4_ = local_2c0;
            b_27.hi._0_4_ = iVar17;
            b_27.hi._4_4_ = uVar6;
            a_27.lo._4_4_ = iVar17;
            a_27.hi._4_4_ = local_2c4;
            a_27.hi._0_4_ = local_2c8;
            uVar20 = local_2c0;
            uVar7 = local_2bc;
            local_278 = iVar17;
            __multf3(a_27,b_27);
            a_28._4_4_ = &local_58;
            a_28._8_4_ = &local_48;
            a_28._0_4_ = &local_38;
            local_3c = local_25c;
            local_40 = local_260;
            local_44 = local_264;
            local_48 = local_268;
            local_4c = 0x3fee11ac;
            local_50 = 0x1e5a16d2;
            local_54 = 0xb0a95b2b;
            local_58 = 0xbf1967a8;
            b_28._4_4_ = uVar7;
            b_28._0_4_ = uVar20;
            b_28._8_4_ = iVar17;
            b_28._12_4_ = uVar6;
            a_28._12_4_ = 0xbf1967a8;
            add_f128((f128)a_28,(f128)b_28);
            local_24c = local_2bc;
            local_250 = local_2c0;
            local_254 = local_2c4;
            local_258 = local_2c8;
            a_29.lo._0_4_ = &local_238;
            local_23c = local_2c;
            local_240 = local_30;
            local_244 = local_34;
            local_248 = local_38;
            a_29.hi._4_4_ = local_2c4;
            a_29.hi._0_4_ = local_2c8;
            b_29.lo._4_4_ = local_2bc;
            b_29.lo._0_4_ = local_2c0;
            b_29.hi._0_4_ = local_38;
            b_29.hi._4_4_ = local_34;
            a_29.lo._4_4_ = local_2c;
            uVar20 = local_2c0;
            uVar7 = local_2bc;
            uVar18 = local_38;
            uVar13 = local_34;
            __multf3(a_29,b_29);
            a_30._4_4_ = &local_58;
            a_30._8_4_ = &local_48;
            a_30._0_4_ = &local_38;
            local_3c = local_22c;
            local_40 = local_230;
            local_44 = local_234;
            local_48 = local_238;
            local_4c = 0x3ff0436e;
            local_50 = 0x526a7ec7;
            local_54 = 0x13bb11e1;
            local_58 = 0x461bee65;
            b_30._4_4_ = uVar7;
            b_30._0_4_ = uVar20;
            b_30._8_4_ = uVar18;
            b_30._12_4_ = uVar13;
            a_30._12_4_ = 0x461bee65;
            add_f128((f128)a_30,(f128)b_30);
            local_21c = local_2bc;
            local_220 = local_2c0;
            local_224 = local_2c4;
            local_228 = local_2c8;
            a_31.lo._0_4_ = &local_208;
            local_20c = local_2c;
            local_210 = local_30;
            local_214 = local_34;
            local_218 = local_38;
            a_31.hi._4_4_ = local_2c4;
            a_31.hi._0_4_ = local_2c8;
            b_31.lo._4_4_ = local_2bc;
            b_31.lo._0_4_ = local_2c0;
            b_31.hi._0_4_ = local_38;
            b_31.hi._4_4_ = local_34;
            a_31.lo._4_4_ = local_2c;
            uVar20 = local_2c0;
            uVar7 = local_2bc;
            uVar18 = local_38;
            uVar13 = local_34;
            __multf3(a_31,b_31);
            a_32._4_4_ = &local_58;
            a_32._8_4_ = &local_48;
            a_32._0_4_ = &local_38;
            local_3c = local_1fc;
            local_40 = local_200;
            local_44 = local_204;
            local_48 = local_208;
            local_4c = 0x3ff28b4d;
            local_50 = 0xf2f3f047;
            local_54 = 0xe65458a7;
            local_58 = 0x48456555;
            b_32._4_4_ = uVar7;
            b_32._0_4_ = uVar20;
            b_32._8_4_ = uVar18;
            b_32._12_4_ = uVar13;
            a_32._12_4_ = 0x48456555;
            add_f128((f128)a_32,(f128)b_32);
            local_1ec = local_2bc;
            local_1f0 = local_2c0;
            local_1f4 = local_2c4;
            local_1f8 = local_2c8;
            a_33.lo._0_4_ = &local_1d8;
            local_1dc = local_2c;
            local_1e0 = local_30;
            local_1e4 = local_34;
            local_1e8 = local_38;
            a_33.hi._4_4_ = local_2c4;
            a_33.hi._0_4_ = local_2c8;
            b_33.lo._4_4_ = local_2bc;
            b_33.lo._0_4_ = local_2c0;
            b_33.hi._0_4_ = local_38;
            b_33.hi._4_4_ = local_34;
            a_33.lo._4_4_ = local_2c;
            uVar20 = local_2c0;
            uVar7 = local_2bc;
            uVar18 = local_38;
            uVar13 = local_34;
            __multf3(a_33,b_33);
            a_34._4_4_ = &local_58;
            a_34._8_4_ = &local_48;
            a_34._0_4_ = &local_38;
            local_3c = local_1cc;
            local_40 = local_1d0;
            local_44 = local_1d4;
            local_48 = local_1d8;
            local_4c = 0x3ff4fc3f;
            local_50 = 0xa615105c;
            local_54 = 0x71550ca0;
            local_58 = 0x7cfb92e;
            b_34._4_4_ = uVar7;
            b_34._0_4_ = uVar20;
            b_34._8_4_ = uVar18;
            b_34._12_4_ = uVar13;
            a_34._12_4_ = 0x7cfb92e;
            add_f128((f128)a_34,(f128)b_34);
            local_1bc = local_2bc;
            local_1c0 = local_2c0;
            local_1c4 = local_2c4;
            local_1c8 = local_2c8;
            a_35.lo._0_4_ = &local_1a8;
            local_1ac = local_2c;
            local_1b0 = local_30;
            local_1b4 = local_34;
            local_1b8 = local_38;
            a_35.hi._4_4_ = local_2c4;
            a_35.hi._0_4_ = local_2c8;
            b_35.lo._4_4_ = local_2bc;
            b_35.lo._0_4_ = local_2c0;
            b_35.hi._0_4_ = local_38;
            b_35.hi._4_4_ = local_34;
            a_35.lo._4_4_ = local_2c;
            uVar20 = local_2c0;
            uVar7 = local_2bc;
            uVar18 = local_38;
            uVar13 = local_34;
            __multf3(a_35,b_35);
            a_36._4_4_ = &local_58;
            a_36._8_4_ = &local_48;
            a_36._0_4_ = &local_38;
            local_3c = local_19c;
            local_40 = local_1a0;
            local_44 = local_1a4;
            local_48 = local_1a8;
            local_4c = 0x3ff763c6;
            local_50 = 0x2775250d;
            local_54 = 0x8288555f;
            local_58 = 0x769f5ce8;
            b_36._4_4_ = uVar7;
            b_36._0_4_ = uVar20;
            b_36._8_4_ = uVar18;
            b_36._12_4_ = uVar13;
            a_36._12_4_ = 0x769f5ce8;
            add_f128((f128)a_36,(f128)b_36);
            uVar13 = local_2c;
            uVar20 = local_30;
            uVar18 = local_34;
            uVar7 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            a_37.lo._0_4_ = &local_198;
            b_37.lo._4_4_ = local_28c;
            b_37.lo._0_4_ = local_290;
            b_37.hi._0_4_ = 0x8e3f924d;
            b_37.hi._4_4_ = 0xecc6f1cf;
            a_37.lo._4_4_ = 0x7636f435;
            a_37.hi = local_298;
            __multf3(a_37,b_37);
            local_17c = local_2bc;
            a_38.lo._0_4_ = &local_178;
            local_180 = local_2c0;
            local_184 = local_2c4;
            local_188 = local_2c8;
            b_38.lo._4_4_ = local_28c;
            b_38.lo._0_4_ = local_290;
            b_38.hi._0_4_ = local_2c8;
            b_38.hi._4_4_ = local_2c4;
            a_38.lo._4_4_ = local_2c0;
            a_38.hi = local_298;
            __multf3(a_38,b_38);
            local_15c = uVar13;
            local_164._4_4_ = uVar20;
            local_164._0_4_ = uVar18;
            local_168 = uVar7;
            a_39.lo._0_4_ = &local_158;
            a_39.hi._4_4_ = local_174;
            a_39.hi._0_4_ = local_178;
            b_39.lo._4_4_ = local_16c;
            b_39.lo._0_4_ = local_170;
            b_39.hi._0_4_ = uVar7;
            b_39.hi._4_4_ = uVar18;
            a_39.lo._4_4_ = local_2c0;
            __multf3(a_39,b_39);
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
            uVar20 = uVar23 & 0x7fffffff;
            if (uVar20 + 0xc3ff0000 < uVar20 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
              local_174 = (uint)(uVar29 != 0);
              uVar8 = uVar30 & 0xfffffff ^ 0x8000000;
              uVar20 = uVar30 >> 0x1c | uVar31 << 4;
              uVar13 = (uint)(0x8000000 < (uVar30 & 0xfffffff));
              if (uVar8 == 0) {
                uVar13 = local_174;
              }
              uVar14 = uVar23 << 4 | uVar31 >> 0x1c;
              if (uVar13 == 0) {
                uVar14 = uVar14 + 0x40000000;
                if (uVar29 == 0 && uVar8 == 0) {
                  uVar13 = uVar20 + (uVar30 >> 0x1c & 1);
                  uVar14 = uVar14 + (uVar13 < uVar20);
                  uVar20 = uVar13;
                }
              }
              else {
                uVar14 = uVar14 + (uVar20 + 1 == 0) + 0x40000000;
                uVar20 = uVar20 + 1;
              }
            }
            else {
              uVar13 = uVar30;
              if (uVar30 == 0) {
                uVar13 = uVar29;
              }
              bVar2 = 0x7fff0000 < uVar20;
              if ((uVar20 ^ 0x7fff0000) == 0) {
                bVar2 = uVar31 != 0;
              }
              if (uVar31 == 0 && (uVar20 ^ 0x7fff0000) == 0) {
                bVar2 = uVar13 != 0;
              }
              if (bVar2) {
                uVar20 = uVar30 >> 0x1c | uVar31 << 4;
                uVar14 = (uVar23 & 0x7fff) << 4 | uVar31 >> 0x1c | 0x7ff80000;
              }
              else {
                uVar13 = uVar20 >> 0x10;
                if (uVar31 == 0xffffffff && uVar20 == 0x43feffff || uVar13 < 0x43ff) {
                  uVar20 = 0;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 shift@[???] */
                  uVar8 = 0x3c01 - uVar13;
                  uVar14 = 0;
                  if (uVar8 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
                    uVar13 = uVar13 - 1;
                    local_514[0x57] = uVar29;
                    local_514[0x58] = uVar30;
                    local_514[0x59] = uVar31;
                    local_514[0x56] = 0;
                    local_514[0x55] = 0;
                    local_514[0x54] = 0;
                    local_514[0x53] = 0;
                    local_514[0x5a] = uVar23 & 0xffff | 0x10000;
                    local_514[0x4b] = uVar29;
                    local_514[0x4c] = uVar30;
                    local_514[0x4d] = uVar31;
                    local_514[0x4e] = local_514[0x5a];
                    local_514[0x52] = 0;
                    iVar17 = -(uVar13 >> 3 & 0xc);
                    local_514[0x51] = 0;
                    local_514[0x50] = 0;
                    local_514[0x4f] = 0;
                    uVar20 = uVar8 >> 3 & 0xc;
                    uVar24 = *(uint *)((int)local_514 + uVar20 + 0x134);
                    uVar21 = *(uint *)((int)local_514 + iVar17 + 0x160) |
                             *(uint *)((int)local_514 + iVar17 + 0x164) |
                             *(uint *)((int)local_514 + iVar17 + 0x15c);
                    uVar25 = *(uint *)((int)local_514 + uVar20 + 0x130);
                    uVar14 = *(uint *)((int)local_514 + uVar20 + 0x138);
                    uVar27 = *(uint *)((int)local_514 + uVar20 + 300) >> (uVar8 & 0x1f);
                    uVar20 = uVar8 & 0x1f ^ 0x1f;
                    iVar19 = (uVar25 << 1) << uVar20;
                    bVar3 = (uVar21 | *(uint *)((int)local_514 + iVar17 + 0x168)) << (uVar13 & 0x1f)
                            == 0;
                    bVar5 = (uVar21 >> 1) >> (uVar13 & 0x1f ^ 0x1f) == 0;
                    uVar13 = uVar24 >> (uVar8 & 0x1f) | (uVar14 << 1) << uVar20;
                    uVar20 = uVar25 >> (uVar8 & 0x1f) | (uVar24 << 1) << uVar20;
                    uVar14 = (uVar14 >> (uVar8 & 0x1f)) << 4 | uVar13 >> 0x1c;
                    local_174 = uVar20 >> 0x1c;
                    uVar20 = uVar20 & 0xfffffff;
                    uVar8 = uVar20 ^ 0x8000000;
                    bVar2 = uVar20 >> 0x1b == 0;
                    if (uVar8 == 0) {
                      bVar2 = (uVar27 == 0 && iVar19 == 0) && (bVar3 && bVar5);
                    }
                    uVar20 = local_174 | uVar13 << 4;
                    if (bVar2) {
                      if (((uVar27 == 0 && iVar19 == 0) && (bVar3 && bVar5)) && uVar8 == 0) {
                        uVar20 = (local_174 & 1) + uVar20;
                        uVar14 = uVar14 + (uVar20 < (local_174 & 1));
                      }
                    }
                    else {
                      uVar20 = uVar20 + 1;
                      uVar14 = uVar14 + (uVar20 == 0);
                    }
                  }
                }
                else {
                  uVar20 = 0;
                  uVar14 = 0x7ff00000;
                }
              }
            }
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u64 aAbs@[???] */
            uVar13 = uVar14 & 0x7fffffff;
            if (uVar13 - 0x100000 >> 0x15 < 0x3ff) {
              uVar27 = uVar20 << 0x1c;
              uVar13 = (uVar13 >> 4) + 0x3c000000;
              uVar8 = 0;
              uVar20 = uVar20 >> 4 | uVar14 << 0x1c;
            }
            else if (uVar13 >> 0x14 < 0x7ff) {
              if (uVar20 == 0 && uVar13 == 0) {
                uVar8 = 0;
                uVar27 = 0;
                uVar20 = 0;
                uVar13 = 0;
              }
              else {
                    /* Unresolved local var: u32 resultExponent@[???] */
                local_514[0x48] = uVar13;
                local_514[0x47] = uVar20;
                local_514[0x4a] = 0;
                local_514[0x49] = 0;
                local_514[0x46] = 0;
                local_514[0x45] = 0;
                local_514[0x44] = 0;
                local_514[0x43] = 0;
                iVar17 = LZCOUNT(uVar20) + 0x20;
                if (uVar13 != 0) {
                  iVar17 = LZCOUNT(uVar13);
                }
                uVar21 = iVar17 + 0x31;
                uVar13 = uVar21 & 0x1f ^ 0x1f;
                iVar19 = -(uVar21 >> 3 & 0xc);
                uVar8 = *(uint *)((int)local_514 + iVar19 + 0x11c);
                uVar27 = *(uint *)((int)local_514 + iVar19 + 0x120);
                uVar25 = *(uint *)((int)local_514 + iVar19 + 0x124);
                uVar20 = uVar25 << (uVar21 & 0x1f) | (uVar27 >> 1) >> uVar13;
                uVar27 = uVar27 << (uVar21 & 0x1f) | (uVar8 >> 1) >> uVar13;
                local_174 = 0x3c01;
                uVar13 = (0x3c01 - (iVar17 + 0x75U & 0x7f)) * 0x10000 |
                         (*(int *)((int)local_514 + iVar19 + 0x128) << (uVar21 & 0x1f) |
                         (uVar25 >> 1) >> uVar13) ^ 0x10000;
                uVar8 = uVar8 << (uVar21 & 0x1f);
              }
            }
            else {
              uVar27 = uVar20 << 0x1c;
              uVar13 = uVar13 >> 4 | 0x7fff0000;
              uVar8 = 0;
              uVar20 = uVar20 >> 4 | uVar14 << 0x1c;
            }
            a_40._4_4_ = &local_58;
            a_40._8_4_ = &local_48;
            local_50 = uVar31;
            local_58 = uVar29;
            local_4c = uVar23;
            local_54 = uVar30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
            uVar13 = uVar13 | uVar14 & 0x80000000 | uVar23 & 0x80000000;
            a_40._0_4_ = &local_38;
            local_3c = uVar13 ^ 0x80000000;
            b_40._4_4_ = local_16c;
            b_40._0_4_ = local_170;
            b_40._8_4_ = uVar7;
            b_40._12_4_ = uVar18;
            a_40._12_4_ = local_174;
            local_48 = uVar8;
            local_44 = uVar27;
            local_40 = uVar20;
            add_f128((f128)a_40,(f128)b_40);
            local_dc = local_2c;
            local_e0 = local_30;
            uVar25 = local_34;
            uVar21 = local_38;
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
            uVar14 = local_2ec & 0x7fffffff;
            if (uVar14 + 0xc3ff0000 < uVar14 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
              uVar24 = (uint)(local_2f8 != 0);
              uVar9 = local_2f4 & 0xfffffff ^ 0x8000000;
              uVar14 = local_2f4 >> 0x1c | local_2f0 << 4;
              uVar16 = (uint)(0x8000000 < (local_2f4 & 0xfffffff));
              if (uVar9 == 0) {
                uVar16 = uVar24;
              }
              uVar15 = local_2ec << 4 | local_2f0 >> 0x1c;
              if (uVar16 == 0) {
                uVar15 = uVar15 + 0x40000000;
                if (local_2f8 == 0 && uVar9 == 0) {
                  uVar16 = uVar14 + (local_2f4 >> 0x1c & 1);
                  uVar15 = uVar15 + (uVar16 < uVar14);
                  uVar14 = uVar16;
                }
                else {
                }
              }
              else {
                uVar15 = uVar15 + (uVar14 + 1 == 0) + 0x40000000;
                uVar14 = uVar14 + 1;
              }
            }
            else {
              uVar24 = local_2f4;
              if (local_2f4 == 0) {
                uVar24 = local_2f8;
              }
              bVar2 = 0x7fff0000 < uVar14;
              if ((uVar14 ^ 0x7fff0000) == 0) {
                bVar2 = local_2f0 != 0;
              }
              if (local_2f0 == 0 && (uVar14 ^ 0x7fff0000) == 0) {
                bVar2 = uVar24 != 0;
              }
              uVar24 = local_2f4;
              if (bVar2) {
                uVar14 = local_2f4 >> 0x1c | local_2f0 << 4;
                uVar15 = (local_2ec & 0x7fff) << 4 | local_2f0 >> 0x1c | 0x7ff80000;
              }
              else {
                uVar16 = uVar14 >> 0x10;
                if (local_2f0 == 0xffffffff && uVar14 == 0x43feffff || uVar16 < 0x43ff) {
                  uVar14 = 0;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 shift@[???] */
                  uVar9 = 0x3c01 - uVar16;
                  uVar15 = 0;
                  if (uVar9 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
                    uVar16 = uVar16 - 1;
                    local_514[0x3f] = local_2f8;
                    local_514[0x40] = local_2f4;
                    local_514[0x41] = local_2f0;
                    local_514[0x3e] = 0;
                    local_514[0x3d] = 0;
                    local_514[0x3c] = 0;
                    local_514[0x3b] = 0;
                    local_514[0x42] = local_2ec & 0xffff | 0x10000;
                    local_514[0x35] = local_2f0;
                    local_514[0x33] = local_2f8;
                    local_514[0x34] = local_2f4;
                    local_514[0x36] = local_514[0x42];
                    local_514[0x3a] = 0;
                    iVar17 = -(uVar16 >> 3 & 0xc);
                    local_514[0x39] = 0;
                    local_514[0x38] = 0;
                    local_514[0x37] = 0;
                    uVar14 = uVar9 >> 3 & 0xc;
                    uVar26 = *(uint *)((int)local_514 + uVar14 + 0xd4);
                    uVar15 = *(uint *)((int)local_514 + iVar17 + 0x100) |
                             *(uint *)((int)local_514 + iVar17 + 0x104) |
                             *(uint *)((int)local_514 + iVar17 + 0xfc);
                    uVar22 = *(uint *)((int)local_514 + uVar14 + 0xd0);
                    uVar24 = *(uint *)((int)local_514 + uVar14 + 0xd8);
                    uVar28 = *(uint *)((int)local_514 + uVar14 + 0xcc) >> (uVar9 & 0x1f);
                    uVar14 = uVar9 & 0x1f ^ 0x1f;
                    iVar19 = (uVar22 << 1) << uVar14;
                    bVar3 = (uVar15 | *(uint *)((int)local_514 + iVar17 + 0x108)) << (uVar16 & 0x1f)
                            == 0;
                    bVar5 = (uVar15 >> 1) >> (uVar16 & 0x1f ^ 0x1f) == 0;
                    uVar16 = uVar26 >> (uVar9 & 0x1f) | (uVar24 << 1) << uVar14;
                    uVar14 = uVar22 >> (uVar9 & 0x1f) | (uVar26 << 1) << uVar14;
                    uVar15 = (uVar24 >> (uVar9 & 0x1f)) << 4 | uVar16 >> 0x1c;
                    uVar24 = uVar14 >> 0x1c;
                    uVar14 = uVar14 & 0xfffffff;
                    uVar9 = uVar14 ^ 0x8000000;
                    bVar2 = uVar14 >> 0x1b == 0;
                    if (uVar9 == 0) {
                      bVar2 = (uVar28 == 0 && iVar19 == 0) && (bVar3 && bVar5);
                    }
                    uVar14 = uVar24 | uVar16 << 4;
                    if (bVar2) {
                      if (((uVar28 == 0 && iVar19 == 0) && (bVar3 && bVar5)) && uVar9 == 0) {
                        uVar14 = (uVar24 & 1) + uVar14;
                        uVar15 = uVar15 + (uVar14 < (uVar24 & 1));
                      }
                    }
                    else {
                      uVar14 = uVar14 + 1;
                      uVar15 = uVar15 + (uVar14 == 0);
                    }
                  }
                }
                else {
                  uVar14 = 0;
                  uVar15 = 0x7ff00000;
                }
              }
            }
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u64 aAbs@[???] */
            uVar16 = uVar15 & 0x7fffffff;
            if (uVar16 - 0x100000 >> 0x15 < 0x3ff) {
              uVar9 = uVar14 << 0x1c;
              uVar16 = (uVar16 >> 4) + 0x3c000000;
              uVar28 = uVar14 >> 4 | uVar15 << 0x1c;
              uVar14 = 0;
            }
            else if (uVar16 >> 0x14 < 0x7ff) {
              if (uVar14 == 0 && uVar16 == 0) {
                uVar14 = 0;
                uVar9 = 0;
                uVar28 = 0;
                uVar16 = 0;
              }
              else {
                    /* Unresolved local var: u32 resultExponent@[???] */
                local_514[0x30] = uVar16;
                local_514[0x2f] = uVar14;
                local_514[0x32] = 0;
                local_514[0x31] = 0;
                local_514[0x2e] = 0;
                local_514[0x2d] = 0;
                local_514[0x2c] = 0;
                local_514[0x2b] = 0;
                iVar17 = LZCOUNT(uVar14) + 0x20;
                if (uVar16 != 0) {
                  iVar17 = LZCOUNT(uVar16);
                }
                uVar22 = iVar17 + 0x31;
                uVar16 = uVar22 & 0x1f ^ 0x1f;
                iVar19 = -(uVar22 >> 3 & 0xc);
                uVar24 = *(uint *)((int)local_514 + iVar19 + 0xbc);
                uVar9 = *(uint *)((int)local_514 + iVar19 + 0xc0);
                uVar26 = *(uint *)((int)local_514 + iVar19 + 0xc4);
                uVar14 = uVar24 << (uVar22 & 0x1f);
                uVar28 = uVar26 << (uVar22 & 0x1f) | (uVar9 >> 1) >> uVar16;
                uVar9 = uVar9 << (uVar22 & 0x1f) | (uVar24 >> 1) >> uVar16;
                uVar24 = 0x3c01;
                uVar16 = (0x3c01 - (iVar17 + 0x75U & 0x7f)) * 0x10000 |
                         (*(int *)((int)local_514 + iVar19 + 200) << (uVar22 & 0x1f) |
                         (uVar26 >> 1) >> uVar16) ^ 0x10000;
              }
            }
            else {
              uVar9 = uVar14 << 0x1c;
              uVar16 = uVar16 >> 4 | 0x7fff0000;
              uVar28 = uVar14 >> 4 | uVar15 << 0x1c;
              uVar14 = 0;
            }
            local_50 = uVar31;
            local_58 = uVar29;
            local_4c = uVar23;
            local_54 = uVar30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
            a_41._8_4_ = &local_48;
            uVar16 = uVar16 | uVar15 & 0x80000000 | local_2ec & 0x80000000;
            a_41._0_4_ = &local_38;
            local_3c = uVar16 ^ 0x80000000;
            a_41._4_4_ = &local_58;
            b_41._4_4_ = local_16c;
            b_41._0_4_ = local_170;
            b_41._8_4_ = uVar7;
            b_41._12_4_ = uVar18;
            a_41._12_4_ = uVar24;
            local_48 = uVar14;
            local_44 = uVar9;
            local_40 = uVar28;
            add_f128((f128)a_41,(f128)b_41);
            local_13c = local_2c;
            local_140 = local_30;
            local_144 = local_34;
            local_148 = local_38;
            a_42.lo._0_4_ = &local_138;
            b_42.hi._0_4_ = local_38;
            b_42.lo = 0x4000000000000000;
            b_42.hi._4_4_ = local_34;
            a_42.lo._4_4_ = local_2c;
            a_42.hi = 0;
            __multf3(a_42,b_42);
            a_43.lo._0_4_ = &local_108;
            a_43.hi._4_4_ = uVar9;
            a_43.hi._0_4_ = uVar14;
            b_43.lo._4_4_ = uVar16;
            b_43.lo._0_4_ = uVar28;
            b_43.hi._0_4_ = uVar8;
            b_43.hi._4_4_ = uVar27;
            a_43.lo._4_4_ = uVar20;
            uVar29 = uVar28;
            uVar30 = uVar16;
            local_128 = uVar14;
            local_124 = uVar9;
            local_120 = uVar28;
            local_11c = uVar16;
            local_118 = uVar8;
            local_114 = uVar27;
            local_110 = uVar20;
            local_10c = uVar13;
            __multf3(a_43,b_43);
            local_4c = local_12c;
            local_50 = local_130;
            local_54 = local_134;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
            a_44._0_4_ = &local_38;
            a_44._4_4_ = &local_58;
            local_58 = local_138;
            local_3c = local_fc ^ 0x80000000;
            local_40 = local_100;
            local_44 = local_104;
            local_48 = local_108;
            b_44._4_4_ = uVar30;
            b_44._0_4_ = uVar29;
            b_44._8_4_ = uVar8;
            b_44._12_4_ = uVar27;
            a_44._8_8_ = CONCAT44(local_fc,&local_48) ^ 0x8000000000000000;
            add_f128((f128)a_44,(f128)b_44);
            uVar31 = local_2c;
            uVar30 = local_30;
            uVar29 = local_34;
            uVar20 = local_38;
            a_45.lo._0_4_ = &local_d8;
            local_e4 = uVar25;
            local_e8 = uVar21;
            a_45.hi._4_4_ = uVar9;
            a_45.hi._0_4_ = uVar14;
            b_45.lo._4_4_ = uVar16;
            b_45.lo._0_4_ = uVar28;
            b_45.hi._0_4_ = uVar21;
            b_45.hi._4_4_ = uVar25;
            a_45.lo._4_4_ = local_e0;
            uVar23 = uVar28;
            uVar7 = uVar16;
            local_f8 = uVar14;
            local_f4 = uVar9;
            local_f0 = uVar28;
            local_ec = uVar16;
            __multf3(a_45,b_45);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
            a_46._0_4_ = &local_38;
            a_46._4_4_ = &local_58;
            local_4c = uVar31;
            local_50 = uVar30;
            local_54 = uVar29;
            local_58 = uVar20;
            local_3c = local_cc ^ 0x80000000;
            local_40 = local_d0;
            local_44 = local_d4;
            local_48 = local_d8;
            b_46._4_4_ = uVar7;
            b_46._0_4_ = uVar23;
            b_46._8_4_ = uVar21;
            b_46._12_4_ = uVar25;
            a_46._8_8_ = CONCAT44(local_cc,&local_48) ^ 0x8000000000000000;
            add_f128((f128)a_46,(f128)b_46);
            a_47.lo._0_4_ = &local_98;
            local_bc = local_2c;
            local_c0 = local_30;
            local_c4 = local_34;
            local_c8 = local_38;
            a_47.hi._4_4_ = local_34;
            a_47.hi._0_4_ = local_38;
            b_47.lo._4_4_ = local_2c;
            b_47.lo._0_4_ = local_30;
            b_47.hi._0_4_ = local_514[0x77];
            b_47.hi._4_4_ = local_334;
            a_47.lo._4_4_ = local_32c;
            __multf3(a_47,b_47);
            a_48.lo._0_4_ = &local_a8;
            a_48.hi._4_4_ = uVar9;
            a_48.hi._0_4_ = uVar14;
            b_48.lo._4_4_ = uVar16;
            b_48.lo._0_4_ = uVar28;
            b_48.hi._0_4_ = 0;
            b_48.hi._4_4_ = 0xe0000000;
            a_48.lo._4_4_ = local_32c;
            local_b8 = uVar14;
            local_b4 = uVar9;
            local_b0 = uVar28;
            local_ac = uVar16;
            __multf3(a_48,b_48);
            a_49.lo._0_4_ = &local_88;
            a_49.hi._4_4_ = local_94;
            a_49.hi._0_4_ = local_98;
            b_49.lo._4_4_ = local_8c;
            b_49.lo._0_4_ = local_90;
            b_49.hi._0_4_ = 0;
            b_49.hi._4_4_ = 0xe0000000;
            a_49.lo._4_4_ = 0x3ffdbcb7;
            __multf3(a_49,b_49);
            a_50.lo._0_4_ = &local_68;
            local_6c = local_2ec;
            local_70 = local_2f0;
            local_74 = local_2f4;
            local_78 = local_2f8;
            uVar10 = 0x33dc323e;
            uVar6 = 0xe3460246;
            a_50.hi._4_4_ = local_2f4;
            a_50.hi._0_4_ = local_2f8;
            b_50.lo._4_4_ = local_2ec;
            b_50.lo._0_4_ = local_2f0;
            b_50.hi._0_4_ = 0xe3460246;
            b_50.hi._4_4_ = 0x33dc323e;
            a_50.lo._4_4_ = 0x5baaafad;
            uVar8 = local_2f0;
            uVar14 = local_2ec;
            __multf3(a_50,b_50);
            a_51._0_4_ = &local_38;
            a_51._4_4_ = &local_58;
            a_51._8_4_ = &local_48;
            local_4c = local_7c;
            local_50 = local_80;
            local_54 = local_84;
            local_58 = local_88;
            local_3c = local_5c;
            local_40 = local_60;
            local_44 = local_64;
            local_48 = local_68;
            b_51._4_4_ = uVar14;
            b_51._0_4_ = uVar8;
            b_51._8_4_ = uVar6;
            b_51._12_4_ = uVar10;
            a_51._12_4_ = local_5c;
            add_f128((f128)a_51,(f128)b_51);
            uVar18 = local_2c;
            uVar23 = local_30;
            uVar30 = local_34;
            uVar20 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            a_52._0_4_ = &local_38;
            a_52._4_4_ = &local_58;
            a_52._8_4_ = &local_48;
            local_4c = local_9c;
            local_50 = local_a0;
            local_3c = local_18c;
            local_54 = local_a4;
            local_58 = local_a8;
            local_40 = local_190;
            local_44 = local_194;
            local_48 = local_198;
            b_52._4_4_ = uVar14;
            b_52._0_4_ = uVar8;
            b_52._8_4_ = uVar6;
            b_52._12_4_ = uVar10;
            a_52._12_4_ = local_5c;
            add_f128((f128)a_52,(f128)b_52);
            uVar13 = local_2c;
            uVar7 = local_30;
            uVar31 = local_34;
            uVar29 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
            a_53._0_4_ = &local_38;
            a_53._4_4_ = &local_58;
            a_53._8_4_ = &local_48;
            local_4c = local_9c;
            local_50 = local_a0;
            local_54 = local_a4;
            local_58 = local_a8;
            local_3c = local_2c ^ 0x80000000;
            local_40 = local_30;
            local_44 = local_34;
            local_48 = local_38;
            b_53._4_4_ = uVar14;
            b_53._0_4_ = uVar8;
            b_53._8_4_ = uVar6;
            b_53._12_4_ = uVar10;
            a_53._12_4_ = local_30;
            add_f128((f128)a_53,(f128)b_53);
            a_54._0_4_ = &local_38;
            a_54._4_4_ = &local_58;
            a_54._8_4_ = &local_48;
            local_3c = local_18c;
            local_40 = local_190;
            local_44 = local_194;
            local_48 = local_198;
            local_4c = local_2c;
            local_50 = local_30;
            local_54 = local_34;
            local_58 = local_38;
            b_54._4_4_ = uVar14;
            b_54._0_4_ = uVar8;
            b_54._8_4_ = uVar6;
            b_54._12_4_ = uVar10;
            a_54._12_4_ = local_2c;
            add_f128((f128)a_54,(f128)b_54);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            a_55._0_4_ = &local_38;
            a_55._4_4_ = &local_58;
            a_55._8_4_ = &local_48;
            local_3c = local_2c;
            local_40 = local_30;
            local_48 = local_38;
            local_44 = local_34;
            local_4c = uVar18;
            local_50 = uVar23;
            local_54 = uVar30;
            local_58 = uVar20;
            b_55._4_4_ = uVar14;
            b_55._0_4_ = uVar8;
            b_55._8_4_ = uVar6;
            b_55._12_4_ = uVar10;
            a_55._12_4_ = local_2c;
            add_f128((f128)a_55,(f128)b_55);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            a_56._0_4_ = &local_38;
            a_56._4_4_ = &local_58;
            a_56._8_4_ = &local_48;
            local_3c = local_14c;
            local_4c = local_2c;
            local_50 = local_30;
            local_54 = local_34;
            local_58 = local_38;
            local_40 = local_150;
            local_44 = local_154;
            local_48 = local_158;
            b_56._4_4_ = uVar14;
            b_56._0_4_ = uVar8;
            b_56._8_4_ = uVar6;
            b_56._12_4_ = uVar10;
            a_56._12_4_ = local_2c;
            add_f128((f128)a_56,(f128)b_56);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            a_57._0_4_ = &local_38;
            a_57._4_4_ = &local_58;
            a_57._8_4_ = &local_48;
            local_4c = uVar13;
            local_50 = uVar7;
            local_54 = uVar31;
            local_58 = uVar29;
            local_3c = local_2c;
            local_40 = local_30;
            local_44 = local_34;
            local_48 = local_38;
            b_57._4_4_ = uVar14;
            b_57._0_4_ = uVar8;
            b_57._8_4_ = uVar6;
            b_57._12_4_ = uVar10;
            a_57._12_4_ = local_2c;
            add_f128((f128)a_57,(f128)b_57);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            puVar11[3] = local_2c;
            puVar11[2] = local_30;
            puVar11[1] = local_34;
            *puVar11 = local_38;
            return;
          }
        }
      }
                    /* Unresolved local var: f128 F0@[DW_OP_breg29(sp): +1008]
                       Unresolved local var: f128 F@[DW_OP_breg29(sp): +1024]
                       Unresolved local var: f128 u@[DW_OP_breg29(sp): +1040]
                       Unresolved local var: math.frexp.Frexp(f128) ym@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: i32 m@[???]
                       Unresolved local var: usize j0@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: f128 f@[???]
                       Unresolved local var: f128 v@[???]
                       Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p9@[???]
                       Unresolved local var: f128 p7@[???]
                       Unresolved local var: f128 p5@[???]
                       Unresolved local var: f128 p3@[???]
                       Unresolved local var: f128 q@[???]
                       Unresolved local var: f128 xm@[???]
                       Unresolved local var: f128 l_hi@[???]
                       Unresolved local var: f128 l_lo@[???]
                       Unresolved local var: i32 uexp@[???]
                       Unresolved local var: f128 frac@[???]
                       Unresolved local var: i32 exp@[???] */
      if (local_4c >> 0x10 == 0) {
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: f128 frac@[???]
                       Unresolved local var: i32 exp@[???] */
        local_514[0x2a] = local_4c;
        local_514[0x27] = uVar31;
        local_514[0x28] = uVar29;
        local_514[0x29] = uVar30;
        local_514[0x26] = 0;
        local_514[0x25] = 0;
        local_514[0x24] = 0;
        local_514[0x23] = 0;
        iVar17 = LZCOUNT(uVar30) + 0x20;
        if (local_4c != 0) {
          iVar17 = LZCOUNT(local_4c);
        }
        iVar19 = LZCOUNT(uVar31) + 0x20;
        if (uVar29 != 0) {
          iVar19 = LZCOUNT(uVar29);
        }
        iVar19 = iVar19 + 0x40;
        if (uVar30 != 0 || local_4c != 0) {
          iVar19 = iVar17;
        }
        uVar30 = iVar19 + 0x71;
        uVar23 = uVar30 & 0x1f ^ 0x1f;
        iVar17 = -(uVar30 >> 3 & 0xc);
        uVar7 = *(uint *)((int)local_514 + iVar17 + 0xa0);
        uVar18 = *(uint *)((int)local_514 + iVar17 + 0xa4);
        uVar20 = *(uint *)((int)local_514 + iVar17 + 0x9c);
        uVar31 = uVar20 << (uVar30 & 0x1f);
        local_538 = -(uVar30 & 0x7f) - 0x3ffe;
        uVar29 = uVar7 << (uVar30 & 0x1f) | (uVar20 >> 1) >> uVar23;
        uVar20 = *(int *)((int)local_514 + iVar17 + 0xa8) << (uVar30 & 0x1f) |
                 (uVar18 >> 1) >> uVar23;
        uVar30 = uVar18 << (uVar30 & 0x1f) | (uVar7 >> 1) >> uVar23;
      }
      else {
        local_538 = (local_4c >> 0x10) - 0x3fff;
        uVar20 = local_4c & 0xffff;
      }
                    /* Unresolved local var: u128 mantissa_mask@[???] */
      round_f128();
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      uVar23 = 0;
      local_1cc = local_2c;
      local_1d0 = local_30;
      local_1d4 = local_34;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u32 result@[???] */
      local_1d8 = local_38;
      if (((-1 < (int)local_2c) && (uVar7 = (local_2c & 0x7fffffff) >> 0x10, 0x3ffe < uVar7)) &&
         (uVar23 = 0xffffffff, 0xffffffdf < uVar7 - 0x401f)) {
        local_514[0x1b] = local_38;
        local_514[0x1c] = local_34;
        local_514[0x1d] = local_30;
        local_514[0x22] = 0;
        local_514[0x21] = 0;
        local_514[0x20] = 0;
        local_514[0x1f] = 0;
        uVar7 = 0x6f - (local_2c >> 0x10);
        local_514[0x1e] = local_2c & 0xffff | 0x10000;
        uVar23 = uVar7 >> 3 & 0xc;
        uVar23 = *(uint *)((int)local_514 + uVar23 + 0x6c) >> (uVar7 & 0x1f) |
                 (*(int *)((int)local_514 + uVar23 + 0x70) << 1) << (uVar7 & 0x1f ^ 0x1f);
      }
      x_00._0_4_ = &local_1c8;
      x_00._4_4_ = &local_1d8;
      x_00._12_4_ = uVar23;
      x_00._8_4_ = 0xfffffff9;
      ldexp__func_39((f128)x_00,in_stack_fffffa48);
      a_06._0_4_ = &local_38;
      a_06._4_4_ = &local_58;
      a_06._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
      local_3c = local_1bc ^ 0x80000000;
      local_40 = local_1c0;
      local_44 = local_1c4;
      local_48 = local_1c8;
      b_06._4_4_ = in_stack_fffffa4c;
      b_06._0_4_ = in_stack_fffffa48;
      b_06._8_4_ = in_stack_fffffa50;
      b_06._12_4_ = in_stack_fffffa54;
      a_06._12_4_ = local_1c4;
      local_58 = uVar31;
      local_54 = uVar29;
      local_50 = uVar30;
      local_4c = uVar20 | 0x3fff0000;
      add_f128((f128)a_06,(f128)b_06);
      a_07._0_4_ = &local_38;
      a_07._4_4_ = &local_58;
      a_07._8_4_ = &local_48;
      local_3c = local_2c;
      local_40 = local_30;
      local_44 = local_34;
      local_48 = local_38;
      local_4c = local_2c;
      local_50 = local_30;
      local_54 = local_34;
      local_58 = local_38;
      b_07._4_4_ = in_stack_fffffa4c;
      b_07._0_4_ = in_stack_fffffa48;
      b_07._8_4_ = in_stack_fffffa50;
      b_07._12_4_ = in_stack_fffffa54;
      a_07._12_4_ = local_2c;
      uVar14 = local_2c;
      add_f128((f128)a_07,(f128)b_07);
      uVar8 = local_2c;
      uVar13 = local_30;
      uVar18 = local_34;
      uVar7 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      local_3c = local_1bc;
      local_40 = local_1c0;
      a_08._0_4_ = &local_38;
      a_08._4_4_ = &local_58;
      a_08._8_4_ = &local_48;
      local_44 = local_1c4;
      local_48 = local_1c8;
      b_08._4_4_ = in_stack_fffffa4c;
      b_08._0_4_ = in_stack_fffffa48;
      b_08._8_4_ = in_stack_fffffa50;
      b_08._12_4_ = in_stack_fffffa54;
      a_08._12_4_ = uVar14;
      local_58 = uVar31;
      local_54 = uVar29;
      local_50 = uVar30;
      local_4c = uVar20 | 0x3fff0000;
      add_f128((f128)a_08,(f128)b_08);
      local_19c = uVar8;
      local_1a0 = uVar13;
      local_1a4 = uVar18;
      a_09.lo._0_4_ = &local_1b8;
      local_18c = local_2c;
      local_190 = local_30;
      local_1a8 = uVar7;
      local_194 = local_34;
      local_198 = local_38;
      a_09.hi._4_4_ = uVar18;
      a_09.hi._0_4_ = uVar7;
      b_09.lo._4_4_ = uVar8;
      b_09.lo._0_4_ = uVar13;
      b_09.hi._0_4_ = local_38;
      b_09.hi._4_4_ = local_34;
      a_09.lo._4_4_ = local_2c;
      uVar20 = local_2c;
      __divtf3(a_09,b_09);
      a_10.lo._0_4_ = &local_188;
      b_10.lo._4_4_ = local_1ac;
      b_10.lo._0_4_ = local_1b0;
      b_10.hi._0_4_ = local_1b8;
      b_10.hi._4_4_ = local_1b4;
      a_10.lo._4_4_ = uVar20;
      a_10.hi._4_4_ = local_1b4;
      a_10.hi._0_4_ = local_1b8;
      __multf3(a_10,b_10);
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
      uVar20 = local_17c & 0x7fffffff;
      if (uVar20 + 0xc3ff0000 < uVar20 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
        uVar29 = local_184 & 0xfffffff ^ 0x8000000;
        uVar20 = local_184 >> 0x1c | local_180 << 4;
        bVar2 = 0x8000000 < (local_184 & 0xfffffff);
        if (uVar29 == 0) {
          bVar2 = local_188 != 0;
        }
        uVar31 = local_17c << 4 | local_180 >> 0x1c;
        if (bVar2) {
          uVar31 = uVar31 + (uVar20 + 1 == 0) + 0x40000000;
          uVar20 = uVar20 + 1;
        }
        else {
          uVar31 = uVar31 + 0x40000000;
          if (local_188 == 0 && uVar29 == 0) {
            uVar29 = uVar20 + (local_184 >> 0x1c & 1);
            uVar31 = uVar31 + (uVar29 < uVar20);
            uVar20 = uVar29;
          }
        }
      }
      else {
        uVar29 = local_184;
        if (local_184 == 0) {
          uVar29 = local_188;
        }
        bVar2 = 0x7fff0000 < uVar20;
        if ((uVar20 ^ 0x7fff0000) == 0) {
          bVar2 = local_180 != 0;
        }
        if (local_180 == 0 && (uVar20 ^ 0x7fff0000) == 0) {
          bVar2 = uVar29 != 0;
        }
        if (bVar2) {
          uVar20 = local_184 >> 0x1c | local_180 << 4;
          uVar31 = (local_17c & 0x7fff) << 4 | local_180 >> 0x1c | 0x7ff80000;
        }
        else {
          uVar29 = uVar20 >> 0x10;
          if (local_180 == 0xffffffff && uVar20 == 0x43feffff || uVar29 < 0x43ff) {
            uVar20 = 0;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 shift@[???] */
            uVar30 = 0x3c01 - uVar29;
            uVar31 = 0;
            if (uVar30 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
              uVar29 = uVar29 - 1;
              local_514[0x17] = local_188;
              local_514[0x18] = local_184;
              local_514[0x19] = local_180;
              local_514[0x16] = 0;
              local_514[0x15] = 0;
              local_514[0x14] = 0;
              local_514[0x13] = 0;
              local_514[0x1a] = local_17c & 0xffff | 0x10000;
              local_514[0xb] = local_188;
              local_514[0xc] = local_184;
              local_514[0xd] = local_180;
              local_514[0xe] = local_514[0x1a];
              local_514[0x12] = 0;
              iVar17 = -(uVar29 >> 3 & 0xc);
              local_514[0x11] = 0;
              local_514[0x10] = 0;
              local_514[0xf] = 0;
              uVar20 = uVar30 >> 3 & 0xc;
              uVar8 = *(uint *)((int)local_514 + uVar20 + 0x34);
              uVar18 = *(uint *)((int)local_514 + iVar17 + 0x60) |
                       *(uint *)((int)local_514 + iVar17 + 100) |
                       *(uint *)((int)local_514 + iVar17 + 0x5c);
              uVar13 = *(uint *)((int)local_514 + uVar20 + 0x30);
              uVar31 = *(uint *)((int)local_514 + uVar20 + 0x38);
              uVar7 = *(uint *)((int)local_514 + uVar20 + 0x2c) >> (uVar30 & 0x1f);
              uVar20 = uVar30 & 0x1f ^ 0x1f;
              iVar19 = (uVar13 << 1) << uVar20;
              bVar3 = (uVar18 | *(uint *)((int)local_514 + iVar17 + 0x68)) << (uVar29 & 0x1f) == 0;
              bVar5 = (uVar18 >> 1) >> (uVar29 & 0x1f ^ 0x1f) == 0;
              uVar18 = uVar8 >> (uVar30 & 0x1f) | (uVar31 << 1) << uVar20;
              uVar20 = uVar13 >> (uVar30 & 0x1f) | (uVar8 << 1) << uVar20;
              uVar31 = (uVar31 >> (uVar30 & 0x1f)) << 4 | uVar18 >> 0x1c;
              uVar29 = uVar20 >> 0x1c;
              uVar20 = uVar20 & 0xfffffff;
              uVar30 = uVar20 ^ 0x8000000;
              bVar2 = uVar20 >> 0x1b == 0;
              if (uVar30 == 0) {
                bVar2 = (uVar7 == 0 && iVar19 == 0) && (bVar3 && bVar5);
              }
              uVar20 = uVar29 | uVar18 << 4;
              if (bVar2) {
                if (((uVar7 == 0 && iVar19 == 0) && (bVar3 && bVar5)) && uVar30 == 0) {
                  uVar29 = uVar29 & 1;
                  uVar20 = uVar29 + uVar20;
                  uVar31 = uVar31 + (uVar20 < uVar29);
                }
              }
              else {
                uVar20 = uVar20 + 1;
                uVar31 = uVar31 + (uVar20 == 0);
              }
            }
          }
          else {
            uVar20 = 0;
            uVar31 = 0x7ff00000;
          }
        }
      }
      dVar32 = (double)CONCAT44(uVar31 | local_17c & 0x80000000,uVar20) * 3.8556341504143176e-05 +
               0.000188495868875432;
      uVar29 = (uint)((ulonglong)dVar32 >> 0x20);
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
      uVar20 = uVar29 & 0x7fffffff;
      iVar17 = SUB84(dVar32,0);
      if (uVar20 - 0x100000 >> 0x15 < 0x3ff) {
        local_15c = (uVar20 >> 4) + 0x3c000000;
        local_164 = (longlong)dVar32 << 0x1c;
        iVar17 = 0;
      }
      else if (uVar20 >> 0x14 < 0x7ff) {
        if (iVar17 == 0 && ((ulonglong)dVar32 & 0x7fffffff00000000) == 0) {
          iVar17 = 0;
          local_164 = 0;
          local_15c = 0;
        }
        else {
                    /* Unresolved local var: u32 resultExponent@[???] */
          local_514[7] = iVar17;
          local_514[8] = uVar20;
          local_514[10] = 0;
          local_514[9] = 0;
          local_514[6] = 0;
          local_514[5] = 0;
          local_514[4] = 0;
          local_514[3] = 0;
          iVar19 = LZCOUNT(iVar17) + 0x20;
          if (((ulonglong)dVar32 & 0x7fffffff00000000) != 0) {
            iVar19 = LZCOUNT(uVar20);
          }
          uVar30 = iVar19 + 0x31;
          uVar31 = uVar30 & 0x1f ^ 0x1f;
          iVar4 = -(uVar30 >> 3 & 0xc);
          uVar7 = *(uint *)((int)local_514 + iVar4 + 0x1c);
          uVar20 = *(uint *)((int)local_514 + iVar4 + 0x20);
          uVar18 = *(uint *)((int)local_514 + iVar4 + 0x24);
          iVar17 = uVar7 << (uVar30 & 0x1f);
          local_164 = CONCAT44(uVar18 << (uVar30 & 0x1f) | (uVar20 >> 1) >> uVar31,
                               uVar20 << (uVar30 & 0x1f) | (uVar7 >> 1) >> uVar31);
          local_15c = (0x3c01 - (iVar19 + 0x75U & 0x7f)) * 0x10000 |
                      (*(int *)((int)local_514 + iVar4 + 0x28) << (uVar30 & 0x1f) |
                      (uVar18 >> 1) >> uVar31) ^ 0x10000;
        }
      }
      else {
        local_15c = uVar20 >> 4 | 0x7fff0000;
        iVar17 = 0;
        local_164 = (longlong)dVar32 << 0x1c;
      }
      uVar6 = (undefined4)local_164;
      local_170 = local_180;
      local_178 = local_188;
      local_16c = local_17c;
      local_174 = local_184;
      a_11.lo._0_4_ = &local_158;
      local_15c = local_15c | uVar29 & 0x80000000;
      b_11.lo._4_4_ = local_17c;
      b_11.lo._0_4_ = local_180;
      b_11.hi._0_4_ = iVar17;
      b_11.hi._4_4_ = uVar6;
      a_11.lo._4_4_ = iVar17;
      a_11.hi._4_4_ = local_184;
      a_11.hi._0_4_ = local_188;
      uVar20 = local_180;
      uVar29 = local_17c;
      local_168 = iVar17;
      __multf3(a_11,b_11);
      a_12._4_4_ = &local_58;
      a_12._8_4_ = &local_48;
      a_12._0_4_ = &local_38;
      local_3c = local_14c;
      local_40 = local_150;
      local_44 = local_154;
      local_48 = local_158;
      local_4c = 0x3ff4fc3f;
      local_50 = 0xa615105c;
      local_54 = 0x784bbb08;
      local_58 = 0xd2dbfdf0;
      b_12._4_4_ = uVar29;
      b_12._0_4_ = uVar20;
      b_12._8_4_ = iVar17;
      b_12._12_4_ = uVar6;
      a_12._12_4_ = 0xd2dbfdf0;
      add_f128((f128)a_12,(f128)b_12);
      local_13c = local_17c;
      local_140 = local_180;
      local_144 = local_184;
      local_148 = local_188;
      a_13.lo._0_4_ = &local_128;
      local_12c = local_2c;
      local_130 = local_30;
      local_134 = local_34;
      local_138 = local_38;
      a_13.hi._4_4_ = local_184;
      a_13.hi._0_4_ = local_188;
      b_13.lo._4_4_ = local_17c;
      b_13.lo._0_4_ = local_180;
      b_13.hi._0_4_ = local_38;
      b_13.hi._4_4_ = local_34;
      a_13.lo._4_4_ = local_2c;
      uVar20 = local_180;
      uVar29 = local_17c;
      uVar30 = local_38;
      uVar31 = local_34;
      __multf3(a_13,b_13);
      a_14._4_4_ = &local_58;
      a_14._8_4_ = &local_48;
      a_14._0_4_ = &local_38;
      local_3c = local_11c;
      local_40 = local_120;
      local_44 = local_124;
      local_48 = local_128;
      local_4c = 0x3ff763c6;
      local_50 = 0x2775250d;
      local_54 = 0x8288552e;
      local_58 = 0xdd595489;
      b_14._4_4_ = uVar29;
      b_14._0_4_ = uVar20;
      b_14._8_4_ = uVar30;
      b_14._12_4_ = uVar31;
      a_14._12_4_ = 0xdd595489;
      add_f128((f128)a_14,(f128)b_14);
      local_10c = local_17c;
      local_110 = local_180;
      local_114 = local_184;
      local_118 = local_188;
      a_15.lo._0_4_ = &local_f8;
      local_fc = local_2c;
      local_100 = local_30;
      local_104 = local_34;
      local_108 = local_38;
      a_15.hi._4_4_ = local_184;
      a_15.hi._0_4_ = local_188;
      b_15.lo._4_4_ = local_17c;
      b_15.lo._0_4_ = local_180;
      b_15.hi._0_4_ = local_38;
      b_15.hi._4_4_ = local_34;
      a_15.lo._4_4_ = local_2c;
      uVar20 = local_180;
      uVar29 = local_17c;
      uVar30 = local_38;
      uVar31 = local_34;
      __multf3(a_15,b_15);
      a_16._4_4_ = &local_58;
      a_16._8_4_ = &local_48;
      a_16._0_4_ = &local_38;
      local_3c = local_ec;
      local_40 = local_f0;
      local_44 = local_f4;
      local_48 = local_f8;
      local_4c = 0x3ffa287a;
      local_50 = 0x7636f435;
      local_54 = 0xecc6f1cf;
      local_58 = 0x8e3fffc3;
      b_16._4_4_ = uVar29;
      b_16._0_4_ = uVar20;
      b_16._8_4_ = uVar30;
      b_16._12_4_ = uVar31;
      a_16._12_4_ = 0x8e3fffc3;
      add_f128((f128)a_16,(f128)b_16);
      uVar31 = local_2c;
      uVar30 = local_30;
      uVar29 = local_34;
      uVar20 = local_38;
      local_dc = local_17c;
      local_e0 = local_180;
      local_e4 = local_184;
      local_e8 = local_188;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_17.lo._0_4_ = &local_d8;
      a_17.hi._4_4_ = local_1b4;
      a_17.hi._0_4_ = local_1b8;
      b_17.lo._4_4_ = local_1ac;
      b_17.lo._0_4_ = local_1b0;
      b_17.hi._0_4_ = local_188;
      b_17.hi._4_4_ = local_184;
      a_17.lo._4_4_ = a_16._4_4_;
      __multf3(a_17,b_17);
      local_bc = uVar31;
      local_c0 = uVar30;
      local_c4 = uVar29;
      local_c8 = uVar20;
      a_18.lo._0_4_ = &local_b8;
      a_18.hi._4_4_ = local_d4;
      a_18.hi._0_4_ = local_d8;
      b_18.lo._4_4_ = local_cc;
      b_18.lo._0_4_ = local_d0;
      b_18.hi._0_4_ = uVar20;
      b_18.hi._4_4_ = uVar29;
      a_18.lo._4_4_ = a_16._4_4_;
      __multf3(a_18,b_18);
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
      if (local_538 == 0) {
        uVar29 = 0;
        uVar20 = 0;
      }
      else {
                    /* Unresolved local var: u7 shift_amt@[???] */
        local_514[2] = 0;
        local_514[1] = 0;
        local_514[0] = 0;
        uVar20 = LZCOUNT((local_538 ^ (int)local_538 >> 0x1f) - ((int)local_538 >> 0x1f)) ^ 0x1f;
        uVar30 = 0x70 - uVar20;
        uVar7 = uVar30 & 0x1f ^ 0x1f;
        iVar17 = -(uVar30 >> 3 & 0xc);
        uVar31 = *(uint *)((int)local_514 + iVar17 + 4);
        uVar29 = uVar31 << (uVar30 & 0x1f) | (*(uint *)((int)local_514 + iVar17) >> 1) >> uVar7;
        uVar20 = uVar20 * 0x10000 +
                 ((*(int *)((int)local_514 + iVar17 + 8) << (uVar30 & 0x1f) | (uVar31 >> 1) >> uVar7
                  ) ^ 0x10000) + 0x3fff0000 | local_538 & 0x80000000;
      }
      local_a4 = 0;
      local_a8 = 0;
      uVar6 = 0xb3580000;
      uVar10 = 0xef311f12;
      a_19.lo._0_4_ = &local_98;
      b_19.lo._4_4_ = uVar20;
      b_19.lo._0_4_ = uVar29;
      b_19.hi._0_4_ = 0xb3580000;
      b_19.hi._4_4_ = 0xef311f12;
      a_19.lo._4_4_ = uVar20;
      a_19.hi = 0;
      uVar30 = uVar29;
      uVar31 = uVar20;
      local_a0 = uVar29;
      local_9c = uVar20;
      __multf3(a_19,b_19);
      a_20._0_4_ = &local_38;
      a_20._4_4_ = &local_58;
      a_20._8_4_ = &local_48;
      iVar17 = uVar23 * 0x20;
      local_4c = local_8c;
      local_50 = local_90;
      local_54 = local_94;
      local_58 = local_98;
      local_40 = *(uint *)(__anon_973087387 + iVar17 + 0xf8);
      a_20._12_4_ = *(undefined4 *)(__anon_973087387 + iVar17 + 0xfc);
      local_48 = *(uint *)(__anon_973087387 + iVar17 + 0xf0);
      local_44 = *(uint *)(__anon_973087387 + iVar17 + 0xf4);
      b_20._4_4_ = uVar31;
      b_20._0_4_ = uVar30;
      b_20._8_4_ = uVar6;
      b_20._12_4_ = uVar10;
      local_3c = a_20._12_4_;
      add_f128((f128)a_20,(f128)b_20);
      uVar18 = local_2c;
      uVar23 = local_30;
      uVar31 = local_34;
      uVar30 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      local_84 = 0;
      local_88 = 0;
      a_21.lo._0_4_ = &local_78;
      uVar10 = 0x18a87a3e;
      uVar6 = 0x69314bce;
      b_21.lo._4_4_ = uVar20;
      b_21.lo._0_4_ = uVar29;
      b_21.hi._0_4_ = 0x69314bce;
      b_21.hi._4_4_ = 0x18a87a3e;
      a_21.lo._4_4_ = 0x2f04d5a6;
      a_21.hi = 0;
      local_80 = uVar29;
      local_7c = uVar20;
      __multf3(a_21,b_21);
      local_40 = *(uint *)(__anon_973087387 + iVar17 + 0x108);
      a_22._12_4_ = *(undefined4 *)(__anon_973087387 + iVar17 + 0x10c);
      local_48 = *(uint *)(__anon_973087387 + iVar17 + 0x100);
      local_44 = *(uint *)(__anon_973087387 + iVar17 + 0x104);
      a_22._0_4_ = &local_38;
      a_22._4_4_ = &local_58;
      a_22._8_4_ = &local_48;
      local_4c = local_6c;
      local_50 = local_70;
      local_54 = local_74;
      local_58 = local_78;
      b_22._4_4_ = uVar20;
      b_22._0_4_ = uVar29;
      b_22._8_4_ = uVar6;
      b_22._12_4_ = uVar10;
      local_3c = a_22._12_4_;
      add_f128((f128)a_22,(f128)b_22);
      uVar13 = local_2c;
      uVar7 = local_30;
      uVar29 = local_34;
      uVar20 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_23.lo._0_4_ = &local_68;
      uVar6 = 0x555f5a68;
      uVar10 = 0xe32a6ab7;
      a_23.hi._4_4_ = local_1b4;
      a_23.hi._0_4_ = local_1b8;
      b_23.lo._4_4_ = local_1ac;
      b_23.lo._0_4_ = local_1b0;
      b_23.hi._0_4_ = 0x555f5a68;
      b_23.hi._4_4_ = 0xe32a6ab7;
      a_23.lo._4_4_ = 0xb1526e50;
      __multf3(a_23,b_23);
      local_3c = uVar13;
      local_40 = uVar7;
      local_48 = uVar20;
      a_24._0_4_ = &local_38;
      a_24._4_4_ = &local_58;
      a_24._8_4_ = &local_48;
      local_44 = uVar29;
      local_4c = local_ac;
      local_50 = local_b0;
      local_54 = local_b4;
      local_58 = local_b8;
      b_24._4_4_ = local_1ac;
      b_24._0_4_ = local_1b0;
      b_24._8_4_ = uVar6;
      b_24._12_4_ = uVar10;
      a_24._12_4_ = local_1b4;
      add_f128((f128)a_24,(f128)b_24);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_25._0_4_ = &local_38;
      a_25._4_4_ = &local_58;
      a_25._8_4_ = &local_48;
      local_4c = local_5c;
      local_50 = local_60;
      local_54 = local_64;
      local_58 = local_68;
      local_3c = local_2c;
      local_40 = local_30;
      local_44 = local_34;
      local_48 = local_38;
      b_25._4_4_ = local_1ac;
      b_25._0_4_ = local_1b0;
      b_25._8_4_ = uVar6;
      b_25._12_4_ = uVar10;
      a_25._12_4_ = local_2c;
      add_f128((f128)a_25,(f128)b_25);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      a_26._0_4_ = &local_38;
      a_26._4_4_ = &local_58;
      a_26._8_4_ = &local_48;
      local_3c = local_2c;
      local_40 = local_30;
      local_48 = local_38;
      local_44 = local_34;
      local_4c = uVar18;
      local_50 = uVar23;
      local_54 = uVar31;
      local_58 = uVar30;
      b_26._4_4_ = local_1ac;
      b_26._0_4_ = local_1b0;
      b_26._8_4_ = uVar6;
      b_26._12_4_ = uVar10;
      a_26._12_4_ = local_2c;
      add_f128((f128)a_26,(f128)b_26);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      puVar11[3] = local_2c;
      puVar11[2] = local_30;
      puVar11[1] = local_34;
      *puVar11 = local_38;
      return;
    }
    a_16._4_4_ = &__anon_973094276;
  }
  if ((*a_16._4_4_ & 0x80000000) == 0 && (~a_16._4_4_[1] & 1) == 0) {
    local_514[0x73] = 0;
    local_514[0x76] = 0xffff0000;
    local_514[0x75] = 0;
    local_514[0x74] = 0;
  }
  else {
    local_514[0x73] = 0;
    local_514[0x76] = 0x7fff8000;
    local_514[0x75] = 0;
    local_514[0x74] = 0;
  }
LAB_0004b6d4:
                    /* Unresolved local var: f128 y@[DW_OP_breg29(sp): +640] */
  puVar11[3] = local_514[0x76];
  puVar11[2] = local_514[0x75];
  puVar11[1] = local_514[0x74];
  *puVar11 = local_514[0x73];
  return;
}

