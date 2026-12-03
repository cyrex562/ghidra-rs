
void __mulxc3(compiler_rt_f80__struct_2_Abi lhs_real,compiler_rt_f80__struct_2_Abi lhs_imag,
             compiler_rt_f80__struct_2_Abi rhs_real,compiler_rt_f80__struct_2_Abi rhs_imag)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_f80__struct_2_Abi b;
  compiler_rt_f80__struct_2_Abi b_00;
  compiler_rt_f80__struct_2_Abi b_01;
  compiler_rt_f80__struct_2_Abi b_02;
  compiler_rt_f80__struct_2_Abi b_03;
  compiler_rt_f80__struct_2_Abi b_04;
  compiler_rt_f80__struct_2_Abi b_05;
  compiler_rt_f80__struct_2_Abi b_06;
  undefined4 uVar3;
  int *piVar4;
  int iVar5;
  uint uVar6;
  ushort uVar7;
  uint uVar8;
  undefined1 *puVar9;
  int iVar10;
  uint uVar11;
  ushort uVar12;
  uint uVar13;
  f80 in_q0;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi a;
  compiler_rt_f80__struct_2_Abi a_00;
  compiler_rt_f80__struct_2_Abi a_01;
  compiler_rt_f80__struct_2_Abi a_02;
  compiler_rt_f80__struct_2_Abi a_03;
  compiler_rt_f80__struct_2_Abi a_04;
  compiler_rt_f80__struct_2_Abi a_05;
  compiler_rt_f80__struct_2_Abi a_06;
  uint in_stack_00000030;
  uint local_164;
  uint local_15c;
  int local_144;
  int local_138;
  uint local_134;
  uint local_130;
  int local_12c;
  uint local_110;
  int local_10c;
  ushort *local_108;
  ushort *local_104;
  int *local_100;
  int local_fc;
  uint local_f8;
  uint local_f4;
  int local_f0;
  int local_ec;
  ushort local_e8;
  int local_e0;
  int local_dc;
  ushort local_d8;
  int local_d0;
  int local_cc;
  ushort local_c8;
  int local_c0;
  int local_bc;
  ushort local_b8;
  undefined4 local_b0;
  undefined4 local_ac;
  undefined2 local_a8;
  undefined4 local_a0;
  undefined4 local_9c;
  ushort local_98;
  undefined4 local_90;
  undefined4 local_8c;
  undefined2 local_88;
  undefined4 local_80;
  undefined4 local_7c;
  undefined2 local_78;
  ushort auStack_70 [4];
  int aiStack_68 [2];
  ushort auStack_60 [4];
  int local_58;
  int local_54;
  ushort local_50;
  int local_48;
  int local_44;
  ushort local_40;
  int local_38;
  uint local_34;
  ushort local_30;
  
  iVar10 = rhs_imag._8_4_;
  local_12c = rhs_real._8_4_;
  uVar3 = lhs_imag._8_4_;
  local_f8 = lhs_real._12_4_;
  local_10c = lhs_real._8_4_;
  piVar4 = (int *)lhs_real.mantissa;
                    /* Unresolved local var: f80 c@[???]
                       Unresolved local var: f80 a@[???]
                       Unresolved local var: f80 b@[???]
                       Unresolved local var: f80 d@[???]
                       Unresolved local var: f80 ac@[???]
                       Unresolved local var: f80 bd@[???]
                       Unresolved local var: f80 ad@[???]
                       Unresolved local var: f80 bc@[???]
                       Unresolved local var: compiler_rt.Complex(f80) z@[???] */
  local_f4 = (uint)rhs_imag.mantissa & 0xffff;
  local_130 = (uint)lhs_imag.mantissa & 0xffff;
  a.mantissa._0_4_ = &local_f0;
  b.exponent = rhs_real.exponent;
  b._10_2_ = rhs_real._10_2_;
  b.mantissa = (ulonglong)local_130;
  b._12_4_ = rhs_real._12_4_;
  a.mantissa._4_4_ = (uint)lhs_imag.mantissa;
  a._8_8_ = lhs_real._8_8_;
  __mulxf3(a,b);
  local_110 = in_stack_00000030 & 0xffff;
  a_00.mantissa._0_4_ = &local_e0;
  local_134 = (uint)rhs_real.mantissa & 0xffff;
  b_00.exponent = rhs_imag.exponent;
  b_00._10_2_ = rhs_imag._10_2_;
  b_00.mantissa = (ulonglong)local_134;
  b_00._12_4_ = rhs_imag._12_4_;
  a_00.mantissa._4_4_ = (uint)rhs_real.mantissa;
  a_00._8_8_ = lhs_imag._8_8_;
  __mulxf3(a_00,b_00);
  a_01.mantissa._0_4_ = &local_d0;
  b_01.exponent = rhs_imag.exponent;
  b_01._10_2_ = rhs_imag._10_2_;
  b_01.mantissa = (ulonglong)local_130;
  b_01._12_4_ = rhs_imag._12_4_;
  a_01.mantissa._4_2_ = rhs_imag.exponent;
  a_01.mantissa._6_2_ = rhs_imag._10_2_;
  a_01._8_8_ = lhs_real._8_8_;
  __mulxf3(a_01,b_01);
  a_02.mantissa._0_4_ = &local_c0;
  local_138 = lhs_imag._8_4_;
  b_02.exponent = rhs_real.exponent;
  b_02._10_2_ = rhs_real._10_2_;
  b_02.mantissa = (ulonglong)local_134;
  b_02._12_4_ = rhs_real._12_4_;
  a_02.mantissa._4_2_ = lhs_imag.exponent;
  a_02.mantissa._6_2_ = lhs_imag._10_2_;
  a_02._8_8_ = lhs_imag._8_8_;
  __mulxf3(a_02,b_02);
  local_54 = local_ec;
  local_58 = local_f0;
  local_50 = local_e8;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_40 = local_d8 ^ 0x8000;
  local_48 = local_e0;
  local_44 = local_dc;
  add_f80(in_q0,in_q1);
  uVar12 = local_30;
  local_164 = local_34;
  local_fc = local_38;
  local_58 = local_d0;
  local_50 = local_c8;
  local_44 = local_bc;
  local_48 = local_c0;
  local_40 = local_b8;
  local_54 = local_cc;
  add_f80(in_q0,in_q1);
  local_104 = auStack_70;
  local_100 = aiStack_68;
  local_108 = auStack_60;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  iVar5 = local_38;
  uVar6 = local_34;
  uVar7 = local_30;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if (((((~uVar12 & 0x7fff) == 0) && (!(local_fc == 0 && local_164 == 0x80000000))) &&
      ((~local_30 & 0x7fff) == 0)) && (!(local_38 == 0 && local_34 == 0x80000000))) {
                    /* Unresolved local var: bool recalc@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
    bVar1 = (uVar3 == 0 && ((uint)rhs_real.mantissa & 0x7fff) == 0x7fff) &&
            lhs_imag._12_4_ == -0x80000000;
    bVar2 = (local_10c == 0 && ((uint)lhs_imag.mantissa & 0x7fff) == 0x7fff) &&
            local_f8 == 0x80000000;
    uVar11 = (uint)(bVar2 || bVar1);
    if (uVar11 == 0) {
      local_144 = lhs_imag._12_4_;
    }
    else {
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
      local_134 = (int)((uint)rhs_real.mantissa << 0x10) >> 0x1f & 0x8000;
      local_144 = 0;
      if ((bool)(~bVar2 & 1) || bVar1) {
        local_144 = -0x80000000;
        local_134 = local_134 | 0x3fff;
      }
                    /* Unresolved local var: u80 sgn@[???] */
      local_130 = (int)((uint)lhs_imag.mantissa << 0x10) >> 0x1f & 0x8000;
      local_f8 = 0;
      if (bVar2) {
        local_130 = local_130 | 0x3fff;
        local_f8 = 0x80000000;
      }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      if ((~(uint)rhs_imag.mantissa & 0x7fff) == 0 &&
          (local_12c != 0 || rhs_real._12_4_ != -0x80000000)) {
        local_12c = 0;
        local_f4 = 0;
        rhs_real._12_4_ = 0;
      }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      local_10c = 0;
      if ((~in_stack_00000030 & 0x7fff) == 0) {
        if (iVar10 == 0 && rhs_imag._12_4_ == -0x80000000) {
          local_138 = 0;
        }
        else {
          local_110 = 0;
          iVar10 = 0;
          local_138 = 0;
          rhs_imag._12_4_ = 0;
        }
      }
      else {
        local_138 = 0;
      }
    }
                    /* Unresolved local var: u80 remove_sign@[???] */
    uVar8 = local_110 & 0x7fff ^ 0x7fff;
    uVar13 = local_f4 & 0x7fff ^ 0x7fff;
    if ((local_12c == 0 && uVar13 == 0) && (rhs_real._12_4_ ^ 0x80000000) == 0 ||
        (iVar10 == 0 && uVar8 == 0) && (rhs_imag._12_4_ ^ 0x80000000) == 0) {
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
      bVar1 = (local_12c == 0 && uVar13 == 0) && (rhs_real._12_4_ ^ 0x80000000) == 0;
      local_15c = 0;
      if ((bool)(~bVar1 & 1) || (iVar10 == 0 && uVar8 == 0) && (rhs_imag._12_4_ ^ 0x80000000) == 0)
      {
        local_15c = 0x80000000;
      }
                    /* Unresolved local var: u80 sign_bit_mask@[???]
                       Unresolved local var: u80 sgn@[???] */
      uVar11 = 0x7fff;
      rhs_real._12_4_ = 0;
      if (bVar1) {
        rhs_real._12_4_ = 0x80000000;
      }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      if ((~local_130 & 0x7fff) == 0 && (local_10c != 0 || local_f8 != 0x80000000)) {
        local_10c = 0;
        local_130 = local_130 & 0x8000;
        local_f8 = 0;
      }
      local_12c = 0;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      if ((~local_134 & 0x7fff) == 0) {
        if (local_138 == 0 && local_144 == -0x80000000) {
          iVar10 = 0;
        }
        else {
          local_134 = local_134 & 0x8000;
          local_138 = 0;
          local_144 = 0;
          iVar10 = 0;
        }
      }
      else {
        iVar10 = 0;
      }
    }
    else {
      local_15c = rhs_imag._12_4_;
      if (uVar11 == 0) {
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
                    /* Unresolved local var: u80 remove_sign@[???] */
        if ((((local_f0 != 0 || (local_e8 & 0x7fff) != 0x7fff) || local_ec != -0x80000000) &&
            ((local_e0 != 0 || (local_d8 & 0x7fff) != 0x7fff) || local_dc != -0x80000000)) &&
           (((local_d0 != 0 || (local_c8 & 0x7fff) != 0x7fff) || local_cc != -0x80000000 &&
            ((local_c0 != 0 || (local_b8 & 0x7fff) != 0x7fff) || local_bc != -0x80000000))))
        goto LAB_0004b8a4;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
        if ((~local_134 & 0x7fff) == 0 && (local_138 != 0 || local_144 != -0x80000000)) {
          local_144 = 0;
          local_134 = local_134 & 0x8000;
          local_138 = 0;
        }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
        if ((local_12c != 0 || rhs_real._12_4_ != 0x80000000) && (local_f4 & 0x7fff) == 0x7fff) {
          local_12c = 0;
          rhs_real._12_4_ = 0;
        }
        uVar11 = local_f8;
        if ((~local_130 & 0x7fff) == 0 && (local_10c != 0 || local_f8 != 0x80000000)) {
          uVar11 = 0;
          local_130 = local_130 & 0x8000;
          local_10c = 0;
        }
        if (((local_110 & 0x7fff) == 0x7fff) && (!(iVar10 == 0 && rhs_imag._12_4_ == 0x80000000))) {
          iVar10 = 0;
          local_15c = 0;
        }
        local_f8 = uVar11;
      }
      else {
      }
    }
    a_03.mantissa._0_4_ = &local_b0;
    b_03._8_4_ = local_12c;
    b_03.mantissa = (ulonglong)local_130;
    b_03._12_4_ = rhs_real._12_4_;
    a_03.mantissa._4_4_ = uVar11;
    a_03._12_4_ = local_f8;
    a_03._8_4_ = local_10c;
    __mulxf3(a_03,b_03);
    a_04.mantissa._0_4_ = &local_a0;
    b_04._8_4_ = iVar10;
    b_04.mantissa = (ulonglong)local_134;
    b_04._12_4_ = local_15c;
    a_04.mantissa._4_4_ = a_03.mantissa._4_4_;
    a_04._12_4_ = local_144;
    a_04._8_4_ = local_138;
    __mulxf3(a_04,b_04);
    local_54 = local_ac;
    puVar9 = (undefined1 *)&local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_9c;
    local_48 = local_a0;
    local_40 = local_98 ^ 0x8000;
    local_58 = local_b0;
    local_50 = local_a8;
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
        local_164 = 0xc0000000;
        puVar9 = __anon_1006647417;
        local_fc = 0;
        uVar6 = 0;
      }
      else {
        uVar6 = 0x7fff;
        local_30 = local_30 | 0x7fff;
        local_fc = 0;
        local_164 = 0x80000000;
      }
    }
    else {
      uVar6 = local_34 | 0x40000000;
      local_fc = local_38;
      local_164 = uVar6;
    }
    a_05.mantissa._0_4_ = &local_90;
    uVar12 = *(ushort *)((int)puVar9 + 8);
    b_05._8_4_ = iVar10;
    b_05.mantissa = (ulonglong)local_130;
    b_05._12_4_ = local_15c;
    a_05.mantissa._4_4_ = uVar6;
    a_05._12_4_ = local_f8;
    a_05._8_4_ = local_10c;
    __mulxf3(a_05,b_05);
    a_06.mantissa._0_4_ = &local_80;
    b_06._8_4_ = local_12c;
    b_06.mantissa = (ulonglong)local_134;
    b_06._12_4_ = rhs_real._12_4_;
    a_06.mantissa._4_4_ = a_05.mantissa._4_4_;
    a_06._12_4_ = local_144;
    a_06._8_4_ = local_138;
    __mulxf3(a_06,b_06);
    local_58 = local_90;
    local_100 = &local_38;
    local_44 = local_7c;
    local_104 = (ushort *)&local_58;
    local_40 = local_78;
    local_108 = (ushort *)&local_48;
    local_48 = local_80;
    local_54 = local_8c;
    local_50 = local_88;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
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
                       Unresolved local var: u32 bExponent@[DW_OP_breg2(r2): 0; DW_OP_constu: 32767;
                       DW_OP_and; DW_OP_constu: 65535; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???] */
    puVar9 = (undefined1 *)local_100;
    if ((local_30 & 0x7fff) < 0x7fff ||
        0x7fff - (local_30 & 0x7fff) <
        (uint)(local_34 < 0x80000000 || 0x80000000 - local_34 < (uint)(local_38 == 0))) {
      if ((local_38 == 0 && (local_30 & 0x7fff) == 0) && local_34 == 0) {
        uVar6 = 0xc0000000;
        local_38 = 0;
        puVar9 = __anon_1006647417;
      }
      else {
        uVar6 = 0x80000000;
        local_30 = local_30 | 0x7fff;
        local_38 = 0;
      }
    }
    else {
      uVar6 = local_34 | 0x40000000;
    }
    iVar5 = local_38;
    uVar7 = *(ushort *)((int)puVar9 + 8);
  }
LAB_0004b8a4:
  piVar4[4] = iVar5;
  *piVar4 = local_fc;
  *local_108 = uVar12;
  piVar4[5] = uVar6;
  piVar4[1] = local_164;
  *local_104 = uVar7;
  *(ushort *)(piVar4 + 6) = uVar7;
  *local_100 = iVar5;
  local_100[1] = uVar6;
  *(ushort *)(piVar4 + 2) = uVar12;
  return;
}

