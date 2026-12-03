
void __divxc3(compiler_rt_f80__struct_2_Abi lhs_real,compiler_rt_f80__struct_2_Abi lhs_imag,
             compiler_rt_f80__struct_2_Abi rhs_real,compiler_rt_f80__struct_2_Abi rhs_imag)

{
  undefined8 uVar1;
  undefined8 uVar2;
  compiler_rt_f80__struct_2_Abi y;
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
  compiler_rt_f80__struct_2_Abi b_09;
  compiler_rt_f80__struct_2_Abi b_10;
  compiler_rt_f80__struct_2_Abi b_11;
  compiler_rt_f80__struct_2_Abi b_12;
  compiler_rt_f80__struct_2_Abi b_13;
  compiler_rt_f80__struct_2_Abi b_14;
  compiler_rt_f80__struct_2_Abi b_15;
  compiler_rt_f80__struct_2_Abi b_16;
  undefined2 uVar3;
  ushort uVar4;
  int *piVar5;
  uint uVar6;
  uint uVar7;
  undefined4 uVar8;
  uint uVar9;
  uint uVar10;
  uint extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  undefined4 extraout_r1_02;
  int iVar11;
  undefined1 *puVar12;
  undefined4 uVar13;
  int iVar14;
  int iVar15;
  uint unaff_r10;
  uint uVar16;
  bool bVar17;
  f80 in_q0;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi x;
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
  compiler_rt_f80__struct_2_Abi a_09;
  compiler_rt_f80__struct_2_Abi a_10;
  compiler_rt_f80__struct_2_Abi a_11;
  compiler_rt_f80__struct_2_Abi a_12;
  compiler_rt_f80__struct_2_Abi a_13;
  compiler_rt_f80__struct_2_Abi a_14;
  compiler_rt_f80__struct_2_Abi a_15;
  compiler_rt_f80__struct_2_Abi a_16;
  uint in_stack_00000030;
  uint local_200;
  uint local_1e8;
  int local_1e4;
  uint local_1e0;
  uint local_1d8;
  int local_1d4;
  uint local_1a8;
  uint local_1a4;
  ushort local_1a0;
  u16 local_198;
  undefined2 uStack_196;
  undefined4 local_194;
  undefined2 local_190;
  int local_188;
  uint local_184;
  ushort local_180;
  uint local_17e;
  ushort local_17a;
  u16 local_178;
  undefined2 uStack_176;
  undefined4 local_174;
  undefined2 local_170;
  int local_168;
  uint local_164;
  ushort local_160;
  uint local_15e;
  ushort local_15a;
  undefined4 local_158;
  undefined4 local_154;
  undefined2 local_150;
  undefined4 local_148;
  undefined4 local_144;
  undefined2 local_140;
  undefined4 local_138;
  undefined4 local_134;
  undefined2 local_130;
  undefined4 local_128;
  undefined4 local_124;
  undefined2 local_120;
  undefined1 auStack_118 [16];
  int local_108;
  uint local_104;
  uint local_100;
  undefined4 local_f8;
  undefined4 local_f4;
  undefined2 local_f0;
  undefined4 local_e8;
  undefined4 local_e4;
  ushort local_e0;
  undefined1 auStack_d8 [16];
  int local_c8;
  uint local_c4;
  uint local_c0;
  int local_b8;
  uint local_b4;
  undefined2 local_b0;
  int local_a8;
  uint local_a4;
  undefined2 local_a0;
  undefined4 local_98;
  undefined4 local_94;
  undefined2 local_90;
  undefined4 local_88;
  undefined4 local_84;
  ushort local_80;
  undefined4 local_78;
  undefined4 local_74;
  undefined2 local_70;
  undefined4 local_68;
  undefined4 local_64;
  ushort local_60;
  undefined4 local_58;
  undefined4 local_54;
  undefined2 local_50;
  undefined4 local_48;
  undefined4 local_44;
  ushort local_40;
  int local_38;
  uint local_34;
  ushort local_30;
  
  uVar7 = lhs_real._12_4_;
  iVar11 = lhs_real._8_4_;
  piVar5 = (int *)lhs_real.mantissa;
                    /* Unresolved local var: f80 d@[???]
                       Unresolved local var: f80 c@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f80 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f80) result@[???] */
  local_1d4 = rhs_imag._8_4_;
  y.exponent = rhs_imag.exponent;
  y._10_2_ = rhs_imag._10_2_;
  y.mantissa = (ulonglong)((uint)rhs_imag.mantissa & 0x7fff);
  y._12_4_ = rhs_imag._12_4_;
  x._8_8_ = rhs_real._8_8_;
  x.mantissa = CONCAT44((uint)rhs_imag.mantissa,&local_1a8) & 0x7fffffffffff;
  __fmaxx(x,y);
  uVar9 = (uint)rhs_real.mantissa & 0xffff;
  uVar10 = (uint)lhs_imag.mantissa & 0xffff;
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???] */
  uVar6 = local_1a0 & 0x7fff;
  if (uVar6 == 0x7fff) {
    uVar6 = 0x80000000 - local_1a4;
    bVar17 = 0x7fffffff < local_1a4;
    local_1a4 = 0x7fffffff;
    if (bVar17 && (local_1a8 == 0) <= uVar6) {
      local_1a4 = 0x80000000;
    }
    local_200 = local_1a4;
    if (1 < local_1a4 + 0x80000001) goto LAB_00048cbc;
LAB_00048d5c:
    uVar6 = 0;
    local_1e0 = rhs_imag._12_4_;
    local_15e = rhs_real._8_4_;
    local_17e = unaff_r10;
    uVar16 = rhs_real._12_4_;
  }
  else {
    if ((local_1a0 & 0x7fff) == 0) {
      if ((local_1a8 == 0 && (local_1a0 & 0x7fff) == 0) && local_1a4 == 0) {
        local_200 = 0x80000000;
        goto LAB_00048d5c;
      }
      uVar6 = uVar6 << 0x10 | local_1a4 >> 0x10;
      iVar15 = LZCOUNT(local_1a8 >> 0x10 | local_1a4 << 0x10) + 0x20;
      if (uVar6 != 0) {
        iVar15 = LZCOUNT(uVar6);
      }
      iVar14 = 0x40;
      if (local_1a8 << 0x10 != 0) {
        iVar14 = LZCOUNT(local_1a8 << 0x10);
      }
      if ((local_1a8 | local_1a4) >> 0x10 == 0 &&
          ((local_1a4 & 0xffff) == 0 && (local_1a0 & 0x7fff) == 0)) {
        iVar15 = iVar14 + 0x40;
      }
      local_1a4 = -iVar15 - 0x3fee;
      uVar6 = -iVar15 + 0x7fffc013;
    }
    else {
      local_1a4 = uVar6 - 0x3fff;
      uVar6 = uVar6 + 0x7fffc002;
    }
    local_200 = local_1a4;
    if (uVar6 < 2) goto LAB_00048d5c;
LAB_00048cbc:
    local_194 = rhs_real._12_4_;
    local_198 = rhs_real.exponent;
    uStack_196 = rhs_real._10_2_;
    local_190 = (undefined2)rhs_imag.mantissa;
    ldexp__func_51(in_q0,(i32)&local_188);
    local_174 = rhs_imag._12_4_;
    local_178 = rhs_imag.exponent;
    uStack_176 = rhs_imag._10_2_;
    uVar6 = (uint)local_17a;
    rhs_imag.mantissa._0_4_ = (uint)local_180;
    local_170 = (undefined2)in_stack_00000030;
    ldexp__func_51(in_q0,(i32)&local_168);
    rhs_real._12_4_ = ZEXT24(local_15a);
    local_1d4 = local_168;
    local_1e0 = local_164;
    in_stack_00000030 = (uint)local_160;
    local_1a4 = extraout_r1;
    rhs_real._8_4_ = local_188;
    uVar16 = local_184;
  }
  a.mantissa._0_4_ = &local_158;
  b.mantissa._4_4_ = uVar6 << 0x10 | local_17e >> 0x10;
  b.mantissa._0_4_ = ((uint)rhs_imag.mantissa & 0xffff) + local_17e * 0x10000;
  b._8_4_ = rhs_real._8_4_;
  b._12_4_ = uVar16;
  a.mantissa._4_4_ = local_1a4;
  a._12_4_ = uVar16;
  a._8_4_ = rhs_real._8_4_;
  __mulxf3(a,b);
  a_00.mantissa._4_4_ = (in_stack_00000030 & 0xffff) + local_15e * 0x10000;
  a_00.mantissa._0_4_ = &local_148;
  b_00.mantissa._4_4_ = rhs_real._12_4_ << 0x10 | local_15e >> 0x10;
  b_00.mantissa._0_4_ = a_00.mantissa._4_4_;
  b_00._8_4_ = local_1d4;
  b_00._12_4_ = local_1e0;
  a_00._12_4_ = local_1e0;
  a_00._8_4_ = local_1d4;
  __mulxf3(a_00,b_00);
  local_44 = local_144;
  local_48 = local_148;
  local_40 = local_140;
  local_54 = local_154;
  local_58 = local_158;
  local_50 = local_150;
  add_f80(in_q0,in_q1);
  uVar4 = local_30;
  uVar6 = local_34;
  iVar15 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_01.mantissa._0_4_ = &local_138;
  b_01._8_4_ = rhs_real._8_4_;
  b_01.mantissa = (ulonglong)uVar10;
  b_01._12_4_ = uVar16;
  a_01.mantissa._4_4_ = extraout_r1_00;
  uVar1 = lhs_real._8_8_;
  a_01._8_8_ = uVar1;
  __mulxf3(a_01,b_01);
  a_02.mantissa._0_4_ = &local_128;
  b_02._8_4_ = local_1d4;
  b_02.mantissa = (ulonglong)uVar9;
  b_02._12_4_ = local_1e0;
  a_02.mantissa._4_4_ = a_01.mantissa._4_4_;
  uVar2 = lhs_imag._8_8_;
  a_02._8_8_ = uVar2;
  __mulxf3(a_02,b_02);
  local_44 = local_124;
  local_48 = local_128;
  local_40 = local_120;
  local_54 = local_134;
  local_58 = local_138;
  local_50 = local_130;
  add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  a_03._12_4_ = local_34;
  a_03._8_4_ = local_38;
  b_03._8_4_ = iVar15;
  b_03.mantissa = (ulonglong)local_30;
  b_03._12_4_ = uVar6;
  a_03.mantissa._4_4_ = uVar6;
  a_03.mantissa._0_4_ = auStack_118;
  __divxf3(a_03,b_03);
  ldexp__func_51(in_q0,(i32)&local_108);
  a_04.mantissa._0_4_ = &local_f8;
  b_04._8_4_ = rhs_real._8_4_;
  b_04.mantissa = (ulonglong)uVar9;
  b_04._12_4_ = uVar16;
  a_04.mantissa._4_4_ = extraout_r1_01;
  a_04._8_8_ = uVar2;
  __mulxf3(a_04,b_04);
  a_05.mantissa._0_4_ = &local_e8;
  b_05._8_4_ = local_1d4;
  b_05.mantissa = (ulonglong)uVar10;
  b_05._12_4_ = local_1e0;
  a_05.mantissa._4_4_ = a_04.mantissa._4_4_;
  a_05._8_8_ = uVar1;
  __mulxf3(a_05,b_05);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_48 = local_e8;
  local_40 = local_e0 ^ 0x8000;
  local_44 = local_e4;
  local_54 = local_f4;
  local_58 = local_f8;
  local_50 = local_f0;
  add_f80(in_q0,in_q1);
  a_06._12_4_ = local_34;
  a_06._8_4_ = local_38;
  b_06._8_4_ = iVar15;
  b_06.mantissa = (ulonglong)local_30;
  b_06._12_4_ = uVar6;
  a_06.mantissa = ZEXT48(auStack_d8);
  __divxf3(a_06,b_06);
  ldexp__func_51(in_q0,(i32)&local_c8);
  local_1d8 = local_c4;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if (((((~local_100 & 0x7fff) != 0) || (local_108 == 0 && local_104 == 0x80000000)) ||
      ((~local_c0 & 0x7fff) != 0)) || (local_c8 == 0 && local_c4 == 0x80000000)) goto LAB_0004988c;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if (((uVar4 & 0x7fff) != 0x7fff) || (iVar15 == 0 && uVar6 == 0x80000000)) {
    if ((iVar15 != 0 || (uVar4 & 0x7fff) != 0) || uVar6 != 0) {
      bVar17 = iVar15 == 0 && uVar6 == 0;
      if (iVar15 == 0 && uVar6 == 0) {
        bVar17 = uVar4 == 0;
      }
      if (!bVar17) goto LAB_0004910c;
    }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    if ((((~(uint)lhs_imag.mantissa & 0x7fff) != 0) || (iVar11 == 0 && uVar7 == 0x80000000)) ||
       (((~(uint)rhs_real.mantissa & 0x7fff) != 0 ||
        (lhs_imag._8_4_ == 0 && lhs_imag._12_4_ == -0x80000000)))) {
                    /* Unresolved local var: u80 sign_bit_mask@[???] */
      uVar6 = (uint)rhs_imag.mantissa & 0xffff | 0x7fff;
      a_11.mantissa._0_4_ = &local_b8;
      b_11._8_4_ = iVar11;
      b_11.mantissa = (ulonglong)uVar6;
      b_11._12_4_ = uVar7;
      a_11.mantissa._4_4_ = local_104;
      a_11._8_8_ = 0x8000000000000000;
      __mulxf3(a_11,b_11);
      b_12.exponent = lhs_imag.exponent;
      b_12._10_2_ = lhs_imag._10_2_;
      b_12.mantissa = (ulonglong)uVar6;
      b_12._12_4_ = lhs_imag._12_4_;
      a_12.mantissa._4_4_ = a_11.mantissa._4_4_;
      a_12.mantissa._0_4_ = &local_a8;
      a_12._8_8_ = 0x8000000000000000;
      __mulxf3(a_12,b_12);
      local_1d8 = local_a4;
      local_104 = local_b4;
      local_108 = local_b8;
      local_c8 = local_a8;
      local_c0._0_2_ = local_a0;
      local_100._0_2_ = local_b0;
      goto LAB_0004988c;
    }
  }
LAB_0004910c:
                    /* Unresolved local var: u80 remove_sign@[???] */
  uVar6 = (uint)lhs_imag.mantissa & 0x7fff;
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
  if (((((iVar11 == 0 && (uVar6 ^ 0x7fff) == 0) && (uVar7 ^ 0x80000000) == 0) ||
       ((lhs_imag._8_4_ == 0 && ((uint)rhs_real.mantissa & 0x7fff) == 0x7fff) &&
        lhs_imag._12_4_ == -0x80000000)) &&
      (((uint)rhs_imag.mantissa & 0x7fff) < 0x8000 &&
       (uint)(0x7fffffff < uVar16) <= ((uint)rhs_imag.mantissa & 0x7fff) - 0x7fff)) &&
     ((in_stack_00000030 & 0x7fff) < 0x8000 &&
      (uint)(0x7fffffff < local_1e0) <= (in_stack_00000030 & 0x7fff) - 0x7fff)) {
                    /* Unresolved local var: f80 boxed_a@[???]
                       Unresolved local var: f80 boxed_b@[???]
                       Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    uVar9 = (uint)lhs_imag.mantissa & 0xffff8000;
    uVar10 = 0;
    if ((iVar11 == 0 && (uVar6 ^ 0x7fff) == 0) && (uVar7 ^ 0x80000000) == 0) {
      uVar9 = uVar9 | 0x3fff;
      uVar10 = 0x80000000;
    }
    b_07._8_4_ = rhs_real._8_4_;
    b_07.mantissa = (ulonglong)(uVar9 & 0xffff);
    b_07._12_4_ = uVar16;
    a_07._8_8_ = (ulonglong)uVar10 << 0x20;
    a_07.mantissa = ZEXT48(&local_98);
    __mulxf3(a_07,b_07);
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    uVar6 = (uint)rhs_real.mantissa & 0xffff8000;
    a_08.mantissa._4_4_ = lhs_imag._8_4_ | (uint)rhs_real.mantissa & 0x7fff ^ 0x7fff;
    uVar7 = 0;
    if (a_08.mantissa._4_4_ == 0 && lhs_imag._12_4_ == -0x80000000) {
      uVar6 = uVar6 | 0x3fff;
      uVar7 = 0x80000000;
    }
    a_08.mantissa._0_4_ = &local_88;
    b_08._8_4_ = local_1d4;
    b_08.mantissa = (ulonglong)(uVar6 & 0xffff);
    b_08._12_4_ = local_1e0;
    a_08._8_8_ = (ulonglong)uVar7 << 0x20;
    __mulxf3(a_08,b_08);
    puVar12 = (undefined1 *)&local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_84;
    local_48 = local_88;
    local_40 = local_80 ^ 0x8000;
    local_54 = local_94;
    local_58 = local_98;
    local_50 = local_90;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    if ((local_30 & 0x7fff) < 0x7fff ||
        0x7fff - (local_30 & 0x7fff) <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if ((local_38 == 0 && (local_30 & 0x7fff) == 0) && local_34 == 0) {
        local_1e8 = 0xc0000000;
        puVar12 = __anon_1006647417;
        local_1e4 = 0;
      }
      else {
        local_30 = local_30 | 0x7fff;
        local_1e4 = 0;
        local_1e8 = 0x80000000;
      }
    }
    else {
      local_1e8 = local_34 | 0x40000000;
      local_1e4 = local_38;
    }
    uVar3 = (undefined2)*(int *)((int)puVar12 + 8);
    b_15._8_4_ = rhs_real._8_4_;
    b_15.mantissa = (ulonglong)(uVar6 & 0xffff);
    b_15._12_4_ = uVar16;
    a_15._8_8_ = (ulonglong)uVar7 << 0x20;
    a_15.mantissa = (ulonglong)CONCAT24(uVar3,&local_78);
    __mulxf3(a_15,b_15);
    a_16.mantissa._0_4_ = &local_68;
    b_16._8_4_ = local_1d4;
    b_16.mantissa = (ulonglong)(uVar9 & 0xffff);
    b_16._12_4_ = local_1e0;
    a_16.mantissa._4_4_ = extraout_r1_02;
    a_16._8_8_ = (ulonglong)uVar10 << 0x20;
    __mulxf3(a_16,b_16);
    local_58 = local_78;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_64;
    local_48 = local_68;
    local_40 = local_60 ^ 0x8000;
    local_54 = local_74;
    local_50 = local_70;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    if (0x7ffe < (local_30 & 0x7fff) &&
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0)) <=
        0x7fff - (local_30 & 0x7fff)) goto LAB_0004982c;
    if ((local_38 == 0 && (local_30 & 0x7fff) == 0) && local_34 == 0) {
LAB_00049864:
      local_1d8 = 0xc0000000;
      puVar12 = __anon_1006647417;
      local_c8 = 0;
      local_100._0_2_ = uVar3;
    }
    else {
      local_30 = local_30 | 0x7fff;
      local_1d8 = 0x80000000;
LAB_0004985c:
      local_c8 = 0;
      puVar12 = (undefined1 *)&local_38;
      local_100._0_2_ = uVar3;
    }
  }
  else {
                    /* Unresolved local var: u80 remove_sign@[???] */
    if (((local_200 != 0x7fffffff) ||
        (0x7fff < uVar6 || uVar6 - 0x7fff < (uint)(0x7fffffff < uVar7))) ||
       (0x7fff < ((uint)rhs_real.mantissa & 0x7fff) ||
        ((uint)rhs_real.mantissa & 0x7fff) - 0x7fff < (uint)(0x7fffffff < (uint)lhs_imag._12_4_)))
    goto LAB_0004988c;
                    /* Unresolved local var: f80 boxed_c@[???]
                       Unresolved local var: f80 boxed_d@[???]
                       Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    uVar6 = (uint)rhs_imag.mantissa & 0xffff8000;
    bVar17 = ((uint)rhs_imag.mantissa & 0x7fff) == 0x7fff;
    if ((rhs_real._8_4_ == 0 && bVar17) && uVar16 == 0x80000000) {
      uVar6 = uVar6 | 0x3fff;
    }
    uVar13 = 0;
    if ((rhs_real._8_4_ == 0 && bVar17) && uVar16 == 0x80000000) {
      uVar13 = 0x80000000;
    }
    b_09._4_8_ = 0;
    b_09.mantissa._0_4_ = uVar10;
    b_09._12_4_ = uVar13;
    a_09._8_8_ = uVar1;
    a_09.mantissa = CONCAT44(uVar6,&local_98) & 0xffffffffffff;
    __mulxf3(a_09,b_09);
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 sgn@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    uVar6 = in_stack_00000030 & 0xffff8000;
    uVar8 = 0;
    if ((local_1d4 == 0 && (in_stack_00000030 & 0x7fff) == 0x7fff) && local_1e0 == 0x80000000) {
      uVar6 = uVar6 | 0x3fff;
      uVar8 = 0x80000000;
    }
    b_10._4_8_ = 0;
    b_10.mantissa._0_4_ = uVar9;
    b_10._12_4_ = uVar8;
    a_10._8_8_ = uVar2;
    a_10.mantissa = CONCAT44(uVar6,&local_88) & 0xffffffffffff;
    __mulxf3(a_10,b_10);
    local_58 = local_98;
    puVar12 = (undefined1 *)&local_38;
    local_44 = local_84;
    local_40 = local_80;
    local_48 = local_88;
    local_54 = local_94;
    local_50 = local_90;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    uVar6 = local_30 & 0x7fff;
    if (uVar6 < 0x7fff ||
        0x7fff - uVar6 <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if ((local_38 == 0 && uVar6 == 0x7fff) && local_34 == 0x80000000) {
        local_1e8 = 0xc0000000;
        puVar12 = __anon_1006647417;
        local_1e4 = 0;
        uVar6 = 0;
      }
      else {
        uVar6 = 0;
        local_30 = local_30 & 0x8000;
        local_1e4 = 0;
        local_1e8 = 0;
      }
    }
    else {
      uVar6 = local_34 | 0x40000000;
      local_1e4 = local_38;
      local_1e8 = uVar6;
    }
    uVar3 = (undefined2)*(int *)((int)puVar12 + 8);
    a_13.mantissa._0_4_ = &local_78;
    b_13._4_8_ = 0;
    b_13.mantissa._0_4_ = uVar9;
    b_13._12_4_ = uVar13;
    a_13.mantissa._4_4_ = uVar6;
    a_13._8_8_ = uVar2;
    __mulxf3(a_13,b_13);
    a_14.mantissa._0_4_ = &local_68;
    b_14._4_8_ = 0;
    b_14.mantissa._0_4_ = uVar10;
    b_14._12_4_ = uVar8;
    a_14.mantissa._4_4_ = a_13.mantissa._4_4_;
    a_14._8_8_ = uVar1;
    __mulxf3(a_14,b_14);
    local_58 = local_78;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_64;
    local_48 = local_68;
    local_40 = local_60 ^ 0x8000;
    local_54 = local_74;
    local_50 = local_70;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 bExponent@[DW_OP_breg2(r2): 0; DW_OP_constu: 32767;
                       DW_OP_and; DW_OP_constu: 65535; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    uVar6 = local_30 & 0x7fff;
    if (uVar6 < 0x7fff ||
        0x7fff - uVar6 <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if ((local_38 == 0 && uVar6 == 0x7fff) && local_34 == 0x80000000) goto LAB_00049864;
      local_1d8 = 0;
      local_30 = local_30 & 0x8000;
      goto LAB_0004985c;
    }
LAB_0004982c:
    puVar12 = (undefined1 *)&local_38;
    local_1d8 = local_34 | 0x40000000;
    local_c8 = local_38;
    local_100._0_2_ = uVar3;
  }
  local_c0._0_2_ = (undefined2)*(int *)((int)puVar12 + 8);
  local_104 = local_1e8;
  local_108 = local_1e4;
LAB_0004988c:
  piVar5[4] = local_c8;
  *piVar5 = local_108;
  piVar5[5] = local_1d8;
  piVar5[1] = local_104;
  *(undefined2 *)(piVar5 + 6) = (undefined2)local_c0;
  *(undefined2 *)(piVar5 + 2) = (undefined2)local_100;
  return;
}

