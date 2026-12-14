
void __mulxc3(compiler_rt_f80__struct_2_Abi lhs_real,compiler_rt_f80__struct_2_Abi lhs_imag,
             compiler_rt_f80__struct_2_Abi rhs_real,compiler_rt_f80__struct_2_Abi rhs_imag)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  bool bVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  bool bVar9;
  compiler_rt_f80__struct_2_Abi b;
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  compiler_rt_f80__struct_2_Abi b_03;
  compiler_rt_f80__struct_2_Abi b_04;
  compiler_rt_f80__struct_2_Abi b_05;
  compiler_rt_f80__struct_2_Abi b_06;
  compiler_rt_f80__struct_2_Abi b_07;
  compiler_rt_f80__struct_2_Abi b_08;
  uint uVar10;
  ushort uVar11;
  int *piVar12;
  int *piVar13;
  ushort uVar14;
  int iVar15;
  int iVar16;
  ushort uVar17;
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  compiler_rt_f80__struct_2_Abi a;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  compiler_rt_f80__struct_2_Abi a_03;
  compiler_rt_f80__struct_2_Abi a_04;
  compiler_rt_f80__struct_2_Abi a_05;
  compiler_rt_f80__struct_2_Abi a_06;
  compiler_rt_f80__struct_2_Abi a_07;
  compiler_rt_f80__struct_2_Abi a_08;
  ushort in_stack_00000040;
  undefined4 uVar22;
  u16 uVar23;
  undefined2 uVar24;
  undefined2 uVar25;
  undefined2 uVar26;
  undefined2 uVar27;
  undefined2 uVar28;
  int local_23c;
  undefined4 local_210;
  undefined4 local_20c;
  undefined4 local_1fc;
  int local_1f8;
  int local_1f4;
  ushort local_1f0;
  u16 local_1e8;
  undefined2 uStack_1e6;
  undefined4 local_1e4;
  undefined4 local_1e0;
  undefined4 local_1dc;
  u16 local_1d8;
  undefined2 uStack_1d6;
  undefined4 local_1d4;
  ushort local_1d0;
  undefined2 uStack_1ce;
  undefined4 local_1cc;
  int local_1c8;
  int local_1c4;
  ushort local_1c0;
  int local_1b8;
  int local_1b4;
  undefined4 local_1b0;
  undefined4 local_1ac;
  u16 local_1a8;
  undefined2 uStack_1a6;
  undefined4 local_1a4;
  ushort local_1a0;
  undefined2 uStack_19e;
  undefined4 local_19c;
  int local_198;
  int local_194;
  ushort local_190;
  u16 local_188;
  undefined2 uStack_186;
  undefined4 local_184;
  undefined4 local_180;
  undefined4 local_17c;
  u16 local_178;
  undefined2 uStack_176;
  undefined4 local_174;
  ushort local_170;
  undefined2 uStack_16e;
  int local_168;
  int local_164;
  ushort local_160;
  int local_158;
  int local_154;
  ushort local_150;
  int local_148;
  int local_144;
  ushort local_140;
  int local_138;
  int local_134;
  undefined4 local_130;
  undefined4 local_12c;
  int local_128;
  uint local_124;
  ushort local_120;
  undefined2 uStack_11e;
  undefined4 local_11c;
  int local_118;
  undefined4 local_114;
  undefined2 local_110;
  int local_108;
  int local_104;
  undefined4 local_100;
  undefined4 local_fc;
  int local_f8;
  uint local_f4;
  ushort local_f0;
  undefined2 uStack_ee;
  undefined4 local_ec;
  int local_e8;
  undefined4 local_e4;
  ushort local_e0;
  int local_d8;
  int local_d4;
  ushort local_d0;
  undefined2 uStack_ce;
  undefined4 local_cc;
  int local_c8;
  int local_c4;
  undefined4 local_c0;
  undefined4 local_bc;
  int local_b8;
  uint local_b4;
  ushort local_b0;
  undefined2 uStack_ae;
  undefined4 local_ac;
  int local_a8;
  undefined4 local_a4;
  undefined2 local_a0;
  int local_98;
  int local_94;
  undefined4 local_90;
  undefined4 local_8c;
  int local_88;
  uint local_84;
  ushort local_80;
  undefined2 uStack_7e;
  undefined4 local_7c;
  int local_78;
  undefined4 local_74;
  undefined2 local_70;
  int local_68;
  int local_64;
  ushort local_60;
  undefined2 uStack_5e;
  int local_58;
  int local_54;
  undefined2 local_50;
  int local_48;
  int local_44;
  ushort local_40;
  int local_38;
  int local_34;
  ushort local_30;
  
  iVar20 = rhs_imag._8_4_;
  iVar21 = rhs_real._8_4_;
  iVar15 = lhs_imag._8_4_;
  iVar16 = lhs_real._12_4_;
  local_23c = lhs_real._8_4_;
  piVar12 = (int *)lhs_real.mantissa;
  a.mantissa._0_4_ = &local_1f8;
                    /* Unresolved local var: f80 d@[???]
                       Unresolved local var: f80 b@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: f80 c@[???]
                       Unresolved local var: f80 ac@[???]
                       Unresolved local var: f80 bd@[???]
                       Unresolved local var: f80 ad@[???]
                       Unresolved local var: f80 bc@[???]
                       Unresolved local var: compiler_rt.Complex(f80) z@[???] */
  local_210 = CONCAT22(local_210._2_2_,(ushort)lhs_imag.mantissa);
  uVar23 = rhs_real.exponent;
  b.mantissa._4_4_ = local_20c;
  b.mantissa._0_4_ = local_210;
  b.exponent = uVar23;
  b._10_2_ = rhs_real._10_2_;
  b._12_4_ = rhs_real._12_4_;
  a.mantissa._4_4_ = local_1fc;
  a._8_8_ = lhs_real._8_8_;
  __mulxf3(a,b);
  local_1e4 = lhs_imag._12_4_;
  local_1e8 = lhs_imag.exponent;
  uStack_1e6 = lhs_imag._10_2_;
  local_1d4 = rhs_imag._12_4_;
  local_1e0 = CONCAT22(local_1e0._2_2_,(ushort)rhs_real.mantissa);
  a_00.mantissa._0_4_ = &local_1c8;
  local_1d8 = rhs_imag.exponent;
  uStack_1d6 = rhs_imag._10_2_;
  _local_1d0 = CONCAT22(uStack_1ce,in_stack_00000040);
  b_00.mantissa._4_4_ = local_1dc;
  b_00.mantissa._0_4_ = local_1e0;
  b_00.exponent = rhs_imag.exponent;
  b_00._10_2_ = rhs_imag._10_2_;
  b_00._12_4_ = rhs_imag._12_4_;
  a_00.mantissa._4_4_ = local_1cc;
  a_00._8_8_ = lhs_imag._8_8_;
  __mulxf3(a_00,b_00);
  local_1a4 = rhs_imag._12_4_;
  local_1a8 = rhs_imag.exponent;
  uStack_1a6 = rhs_imag._10_2_;
  local_1b0 = CONCAT22(local_1b0._2_2_,(ushort)lhs_imag.mantissa);
  _local_1a0 = CONCAT22(uStack_19e,in_stack_00000040);
  a_01.mantissa._0_4_ = &local_198;
  b_01.mantissa._4_4_ = local_1ac;
  b_01.mantissa._0_4_ = local_1b0;
  b_01.exponent = rhs_imag.exponent;
  b_01._10_2_ = rhs_imag._10_2_;
  b_01._12_4_ = rhs_imag._12_4_;
  a_01.mantissa._4_4_ = local_19c;
  a_01._8_8_ = lhs_real._8_8_;
  local_1b8 = local_23c;
  local_1b4 = iVar16;
  __mulxf3(a_01,b_01);
  a_02.mantissa._0_4_ = &local_168;
  local_184 = lhs_imag._12_4_;
  local_188 = lhs_imag.exponent;
  uStack_186 = lhs_imag._10_2_;
  local_180 = CONCAT22(local_180._2_2_,(ushort)rhs_real.mantissa);
  local_174 = rhs_real._12_4_;
  local_178 = rhs_real.exponent;
  uStack_176 = rhs_real._10_2_;
  _local_170 = CONCAT22(uStack_16e,(ushort)rhs_imag.mantissa);
  b_02.mantissa._4_4_ = local_17c;
  b_02.mantissa._0_4_ = local_180;
  b_02.exponent = uVar23;
  b_02._10_2_ = rhs_real._10_2_;
  b_02._12_4_ = rhs_real._12_4_;
  a_02.mantissa._4_4_ = local_19c;
  a_02._8_8_ = lhs_imag._8_8_;
  uVar22 = local_180;
  __mulxf3(a_02,b_02);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_34 = local_1c4;
  local_38 = local_1c8;
  local_44 = local_1f4;
  local_48 = local_1f8;
  local_30 = local_1c0 ^ 0x8000;
  add_f80((f80)CONCAT28((short)&local_38,CONCAT44(&local_48,&local_158)),
          (f80)CONCAT28(uVar23,CONCAT44(local_17c,uVar22)));
  uVar17 = local_150;
  iVar19 = local_154;
  iVar18 = local_158;
  local_48 = local_168;
  local_44 = local_164;
  local_54 = local_194;
  local_58 = local_198;
  local_40 = local_160;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar23,CONCAT44(local_17c,uVar22)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if ((uVar17 & 0x7fff) == 0x7fff) {
    if (iVar18 != 0 || iVar19 != -0x80000000) {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      if ((local_30 & 0x7fff) == 0x7fff) {
        if (local_38 != 0 || local_34 != -0x80000000) {
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u80 remove_sign@[???] */
          bVar3 = iVar15 == 0;
          bVar6 = (~(ushort)rhs_real.mantissa & 0x7fff) == 0;
          bVar1 = lhs_imag._12_4_ == -0x80000000;
          bVar4 = local_23c == 0;
          bVar5 = (~(ushort)lhs_imag.mantissa & 0x7fff) == 0;
          bVar2 = iVar16 == -0x80000000;
          if ((bVar4 && bVar5) && bVar2 || (bVar3 && bVar6) && bVar1) {
            uVar14 = 0;
            iVar16 = 0;
            if ((bVar4 && bVar5) && bVar2) {
              uVar14 = 0x3fff;
              iVar16 = -0x80000000;
            }
            lhs_imag._12_4_ = 0;
            uVar11 = 0;
            local_23c = 0;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
            if ((bool)(~((bVar4 && bVar5) && bVar2) | ((bVar3 && bVar6) && bVar1))) {
              lhs_imag._12_4_ = -0x80000000;
              uVar11 = 0x3fff;
            }
                    /* Unresolved local var: u80 sign_bit_mask@[???] */
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
            lhs_imag.mantissa._0_2_ = uVar14 | (ushort)lhs_imag.mantissa & 0x8000;
            if (((ushort)rhs_imag.mantissa & 0x7fff) == 0x7fff &&
                (iVar21 != 0 || rhs_real._12_4_ != -0x80000000)) {
              rhs_real._12_4_ = 0;
              iVar21 = 0;
              rhs_imag.mantissa._0_2_ = (ushort)rhs_imag.mantissa & 0x8000;
            }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
            rhs_real.mantissa._0_2_ = uVar11 | (ushort)rhs_real.mantissa & 0x8000;
            if ((in_stack_00000040 & 0x7fff) == 0x7fff) {
              if (iVar20 == 0 && rhs_imag._12_4_ == -0x80000000) {
                iVar15 = 0;
              }
              else {
                    /* Unresolved local var: u80 sign_bit_mask@[???] */
                in_stack_00000040 = in_stack_00000040 & 0x8000;
                iVar20 = 0;
                iVar15 = 0;
                rhs_imag._12_4_ = 0;
              }
            }
            else {
              iVar15 = 0;
            }
          }
                    /* Unresolved local var: u80 remove_sign@[???] */
          uVar14 = in_stack_00000040 & 0x7fff ^ 0x7fff;
          uVar10 = rhs_imag._12_4_ ^ 0x80000000;
          if (((iVar21 == 0 && (~(ushort)rhs_imag.mantissa & 0x7fff) == 0) &&
               (rhs_real._12_4_ ^ 0x80000000) == 0) || ((iVar20 == 0 && uVar14 == 0) && uVar10 == 0)
             ) {
            bVar3 = iVar21 == 0;
            bVar6 = (~(ushort)rhs_imag.mantissa & 0x7fff) == 0;
            bVar2 = (rhs_real._12_4_ ^ 0x80000000) == 0;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
            uVar17 = 0;
            rhs_imag._12_4_ = 0;
            rhs_real._12_4_ = 0;
            iVar21 = 0;
            bVar1 = ((ushort)lhs_imag.mantissa & 0x7fff) == 0x7fff;
            if ((bVar3 && bVar6) && bVar2) {
              uVar17 = 0x3fff;
            }
            uVar11 = 0;
            if ((bVar3 && bVar6) && bVar2) {
              rhs_real._12_4_ = 0x80000000;
            }
            bVar4 = local_23c != 0;
            bVar5 = iVar16 != -0x80000000;
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
            if ((bool)(~((bVar3 && bVar6) && bVar2) | ((iVar20 == 0 && uVar14 == 0) && uVar10 == 0))
               ) {
              rhs_imag._12_4_ = 0x80000000;
              uVar11 = 0x3fff;
            }
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
            rhs_imag.mantissa._0_2_ = uVar17 | (ushort)rhs_imag.mantissa & 0x8000;
            if (bVar1 && (bVar4 || bVar5)) {
              local_23c = 0;
            }
            in_stack_00000040 = uVar11 | in_stack_00000040 & 0x8000;
            if (bVar1 && (bVar4 || bVar5)) {
              iVar16 = 0;
            }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
            if (bVar1 && (bVar4 || bVar5)) {
              lhs_imag.mantissa._0_2_ = (ushort)lhs_imag.mantissa & 0x8000;
            }
            if (((ushort)rhs_real.mantissa & 0x7fff) == 0x7fff) {
              if (iVar15 == 0 && lhs_imag._12_4_ == -0x80000000) {
                iVar20 = 0;
              }
              else {
                    /* Unresolved local var: u80 sign_bit_mask@[???] */
                rhs_real.mantissa._0_2_ = (ushort)rhs_real.mantissa & 0x8000;
                iVar15 = 0;
                lhs_imag._12_4_ = 0;
                iVar20 = 0;
              }
            }
            else {
              iVar20 = 0;
            }
          }
          else if (!((bVar4 && bVar5) && bVar2 || (bVar3 && bVar6) && bVar1)) {
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
            if (((((local_1f8 != 0 || (~local_1f0 & 0x7fff) != 0) || local_1f4 != -0x80000000) &&
                 ((local_1c8 != 0 || (~local_1c0 & 0x7fff) != 0) || local_1c4 != -0x80000000)) &&
                ((local_198 != 0 || (~local_190 & 0x7fff) != 0) || local_194 != -0x80000000)) &&
               ((local_168 != 0 || (~local_160 & 0x7fff) != 0) || local_164 != -0x80000000))
            goto LAB_000619ac;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
            bVar1 = ((ushort)rhs_imag.mantissa & 0x7fff) == 0x7fff;
            bVar6 = iVar21 != 0;
            bVar4 = rhs_real._12_4_ != 0x80000000;
            bVar2 = ((ushort)rhs_real.mantissa & 0x7fff) == 0x7fff;
            bVar5 = iVar15 != 0;
            bVar7 = lhs_imag._12_4_ != -0x80000000;
            bVar3 = ((ushort)lhs_imag.mantissa & 0x7fff) == 0x7fff;
            bVar8 = local_23c != 0;
            bVar9 = iVar16 != -0x80000000;
            if ((bVar6 || bVar4) && bVar1) {
              rhs_real._12_4_ = 0;
              iVar21 = 0;
            }
            if (bVar2 && (bVar5 || bVar7)) {
              lhs_imag._12_4_ = 0;
              iVar15 = 0;
            }
            if (bVar3 && (bVar8 || bVar9)) {
              local_23c = 0;
              iVar16 = 0;
            }
            if (bVar2 && (bVar5 || bVar7)) {
              rhs_real.mantissa._0_2_ = (ushort)rhs_real.mantissa & 0x8000;
            }
            if ((bVar6 || bVar4) && bVar1) {
              rhs_imag.mantissa._0_2_ = (ushort)rhs_imag.mantissa & 0x8000;
            }
            if (bVar3 && (bVar8 || bVar9)) {
              lhs_imag.mantissa._0_2_ = (ushort)lhs_imag.mantissa & 0x8000;
            }
            if (((in_stack_00000040 & 0x7fff) == 0x7fff) &&
               (!(iVar20 == 0 && rhs_imag._12_4_ == 0x80000000))) {
                    /* Unresolved local var: u80 sign_bit_mask@[???] */
              in_stack_00000040 = in_stack_00000040 & 0x8000;
              iVar20 = 0;
              rhs_imag._12_4_ = 0;
            }
          }
          _local_120 = CONCAT22(uStack_11e,(ushort)rhs_imag.mantissa);
          local_138 = local_23c;
          local_130 = CONCAT22(local_130._2_2_,(ushort)lhs_imag.mantissa);
          uVar24 = (undefined2)iVar21;
          uVar27 = (undefined2)((uint)iVar21 >> 0x10);
          a_03.mantissa._0_4_ = &local_118;
          a_03._12_4_ = iVar16;
          a_03._8_4_ = local_23c;
          b_03.mantissa._4_4_ = local_12c;
          b_03.mantissa._0_4_ = local_130;
          b_03.exponent = uVar24;
          b_03._10_2_ = uVar27;
          b_03._12_4_ = rhs_real._12_4_;
          a_03.mantissa._4_4_ = local_11c;
          local_134 = iVar16;
          local_128 = iVar21;
          local_124 = rhs_real._12_4_;
          __mulxf3(a_03,b_03);
          _local_f0 = CONCAT22(uStack_ee,in_stack_00000040);
          a_04.mantissa._0_4_ = &local_e8;
          local_100 = CONCAT22(local_100._2_2_,(ushort)rhs_real.mantissa);
          uVar25 = (undefined2)iVar20;
          uVar28 = (undefined2)((uint)iVar20 >> 0x10);
          a_04._12_4_ = lhs_imag._12_4_;
          a_04._8_4_ = iVar15;
          b_04.mantissa._4_4_ = local_fc;
          b_04.mantissa._0_4_ = local_100;
          b_04.exponent = uVar25;
          b_04._10_2_ = uVar28;
          b_04._12_4_ = rhs_imag._12_4_;
          a_04.mantissa._4_4_ = local_ec;
          uVar22 = local_100;
          uVar26 = uVar25;
          local_108 = iVar15;
          local_104 = lhs_imag._12_4_;
          local_f8 = iVar20;
          local_f4 = rhs_imag._12_4_;
          __mulxf3(a_04,b_04);
          local_54 = local_114;
          local_58 = local_118;
          local_50 = local_110;
          local_40 = local_e0 ^ 0x8000;
          local_44 = local_e4;
          local_48 = local_e8;
          add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
                  (f80)CONCAT28(uVar26,CONCAT44(local_fc,uVar22)));
          local_d4 = local_34;
          local_d8 = local_38;
          _local_d0 = CONCAT22(uStack_ce,local_30);
          a_05.mantissa._0_4_ = &local_158;
          b_05.exponent = (short)local_38;
          b_05.mantissa = 0x7fff;
          b_05._10_2_ = (short)((uint)local_38 >> 0x10);
          b_05._12_4_ = local_34;
          a_05.mantissa._4_4_ = local_cc;
          a_05._8_8_ = 0x8000000000000000;
          __mulxf3(a_05,b_05);
          a_06.mantissa._0_4_ = &local_a8;
          local_c8 = local_23c;
          local_c0 = CONCAT22(local_c0._2_2_,(ushort)lhs_imag.mantissa);
          _local_b0 = CONCAT22(uStack_ae,in_stack_00000040);
          a_06._12_4_ = iVar16;
          a_06._8_4_ = local_23c;
          b_06.mantissa._4_4_ = local_bc;
          b_06.mantissa._0_4_ = local_c0;
          b_06.exponent = uVar25;
          b_06._10_2_ = uVar28;
          b_06._12_4_ = rhs_imag._12_4_;
          a_06.mantissa._4_4_ = local_ac;
          local_c4 = iVar16;
          local_b8 = iVar20;
          local_b4 = rhs_imag._12_4_;
          __mulxf3(a_06,b_06);
          a_07.mantissa._0_4_ = &local_78;
          local_90 = CONCAT22(local_90._2_2_,(ushort)rhs_real.mantissa);
          _local_80 = CONCAT22(uStack_7e,(ushort)rhs_imag.mantissa);
          a_07._12_4_ = lhs_imag._12_4_;
          a_07._8_4_ = iVar15;
          b_07.mantissa._4_4_ = local_8c;
          b_07.mantissa._0_4_ = local_90;
          b_07.exponent = uVar24;
          b_07._10_2_ = uVar27;
          b_07._12_4_ = rhs_real._12_4_;
          a_07.mantissa._4_4_ = local_7c;
          uVar22 = local_90;
          local_98 = iVar15;
          local_94 = lhs_imag._12_4_;
          local_88 = iVar21;
          local_84 = rhs_real._12_4_;
          __mulxf3(a_07,b_07);
          piVar13 = &local_58;
          local_54 = local_a4;
          local_58 = local_a8;
          local_50 = local_a0;
          local_44 = local_74;
          local_48 = local_78;
          local_40 = local_70;
          add_f80((f80)CONCAT28((short)&local_48,CONCAT44(piVar13,&local_38)),
                  (f80)CONCAT28(uVar24,CONCAT44(local_8c,uVar22)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
          local_68 = local_38;
          local_64 = local_34;
          _local_60 = CONCAT22(uStack_5e,local_30);
          b_08.exponent = (short)local_38;
          b_08.mantissa = 0x7fff;
          b_08._10_2_ = (short)((uint)local_38 >> 0x10);
          b_08._12_4_ = local_34;
          a_08.mantissa._4_4_ = piVar13;
          a_08.mantissa._0_4_ = &local_148;
          a_08._8_8_ = 0x8000000000000000;
          __mulxf3(a_08,b_08);
          local_38 = local_148;
          iVar18 = local_158;
          iVar19 = local_154;
          local_34 = local_144;
          local_30 = local_140;
          uVar17 = local_150;
        }
      }
    }
  }
LAB_000619ac:
  piVar12[5] = local_34;
  piVar12[4] = local_38;
  piVar12[1] = iVar19;
  *piVar12 = iVar18;
  *(ushort *)(piVar12 + 6) = local_30;
  *(ushort *)(piVar12 + 2) = uVar17;
  return;
}

