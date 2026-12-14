
void __multc3(compiler_rt_f128__struct_0_Abi__struct_1 lhs_real,
             compiler_rt_f128__struct_0_Abi__struct_1 lhs_imag,
             compiler_rt_f128__struct_0_Abi__struct_1 rhs_real,
             compiler_rt_f128__struct_0_Abi__struct_1 rhs_imag)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  undefined1 b_02 [16];
  undefined1 b_03 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  undefined1 b_06 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_07;
  compiler_rt_f128__struct_0_Abi__struct_1 b_08;
  compiler_rt_f128__struct_0_Abi__struct_1 b_09;
  undefined1 b_10 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_11;
  uint uVar4;
  uint uVar5;
  int *piVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  undefined1 a_03 [16];
  undefined1 a_04 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  compiler_rt_f128__struct_0_Abi__struct_1 a_06;
  undefined1 a_07 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_08;
  compiler_rt_f128__struct_0_Abi__struct_1 a_09;
  compiler_rt_f128__struct_0_Abi__struct_1 a_10;
  undefined1 a_11 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_12;
  int in_stack_00000040;
  uint in_stack_00000044;
  int iVar13;
  int iVar14;
  int iVar15;
  int local_270;
  int local_24c;
  int local_21c;
  int local_1f8;
  int local_1f4;
  int local_1f0;
  uint local_1ec;
  int local_1e8;
  int local_1e4;
  int local_1e0;
  uint local_1dc;
  int local_1d8;
  int local_1d4;
  int local_1c8;
  int local_1c4;
  uint local_1c0;
  uint local_1bc;
  int local_1b8;
  int local_1b4;
  int local_1b0;
  uint local_1ac;
  int local_1a8;
  int local_1a4;
  int local_198;
  int local_194;
  int local_190;
  uint local_18c;
  int local_188;
  int local_184;
  int local_180;
  uint local_17c;
  int local_178;
  int local_174;
  int local_170;
  uint local_16c;
  int local_168;
  int local_164;
  int local_160;
  uint local_15c;
  int local_158;
  int local_154;
  int local_150;
  uint local_14c;
  int local_148;
  int local_144;
  uint local_140;
  uint local_13c;
  int local_138;
  int local_134;
  int local_130;
  uint local_12c;
  int local_128;
  int local_124;
  int local_120;
  uint local_11c;
  int local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  int local_108;
  int local_104;
  int local_100;
  uint local_fc;
  int local_f8;
  int local_f4;
  int local_f0;
  uint local_ec;
  int local_e8;
  undefined4 local_e4;
  undefined4 local_e0;
  uint local_dc;
  int local_d8;
  int local_d4;
  uint local_d0;
  uint local_cc;
  int local_c8;
  int local_c4;
  int local_c0;
  uint local_bc;
  int local_b8;
  int local_b4;
  int local_b0;
  uint local_ac;
  int local_a8;
  undefined4 local_a4;
  undefined4 local_a0;
  undefined4 local_9c;
  int local_98;
  int local_94;
  int local_90;
  uint local_8c;
  int local_88;
  int local_84;
  int local_80;
  uint local_7c;
  int local_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  int local_68;
  int local_64;
  uint local_60;
  uint local_5c;
  int local_58;
  int local_54;
  int local_50;
  uint local_4c;
  int local_48;
  int local_44;
  int local_40;
  uint local_3c;
  int local_38;
  int local_34;
  uint local_30;
  uint local_2c;
  
  iVar9 = lhs_real.hi._4_4_;
  iVar10 = (int)lhs_real.hi;
  piVar6 = (int *)lhs_real.lo;
  a.lo._0_4_ = &local_1f8;
                    /* Unresolved local var: f128 d@[???]
                       Unresolved local var: f128 c@[???]
                       Unresolved local var: f128 b@[???]
                       Unresolved local var: f128 a@[???]
                       Unresolved local var: f128 ac@[???]
                       Unresolved local var: f128 bd@[???]
                       Unresolved local var: f128 ad@[???]
                       Unresolved local var: f128 bc@[???]
                       Unresolved local var: compiler_rt.Complex(f128) z@[???] */
  local_21c = (int)rhs_imag.lo;
  b.hi._0_4_ = (int)rhs_real.hi;
  b.lo = lhs_imag.lo;
  b.hi._4_4_ = rhs_real.hi._4_4_;
  a.lo._4_4_ = rhs_real.hi._4_4_;
  a.hi = lhs_real.hi;
  a.lo._4_4_ = rhs_real.hi._4_4_;
  __multf3(a,b);
  local_1e0 = (int)rhs_real.lo;
  local_1dc = rhs_real.lo._4_4_;
  local_1e4 = lhs_imag.hi._4_4_;
  local_1e8 = (int)lhs_imag.hi;
  a_00.lo._0_4_ = &local_1c8;
  local_1d4 = rhs_imag.hi._4_4_;
  local_1d8 = (int)rhs_imag.hi;
  b_00.hi._0_4_ = (int)rhs_imag.hi;
  b_00.lo = rhs_real.lo;
  b_00.hi._4_4_ = rhs_imag.hi._4_4_;
  a_00.lo._4_4_ = a.lo._4_4_;
  a_00.hi = lhs_imag.hi;
  __multf3(a_00,b_00);
  local_1ac = lhs_imag.lo._4_4_;
  local_1b0 = (int)lhs_imag.lo;
  local_24c = (int)lhs_imag.lo;
  local_1a4 = rhs_imag.hi._4_4_;
  local_1a8 = (int)rhs_imag.hi;
  a_01.lo._0_4_ = &local_198;
  local_270 = in_stack_00000040;
  b_01.hi._0_4_ = (int)rhs_imag.hi;
  b_01.lo = lhs_imag.lo;
  b_01.hi._4_4_ = rhs_imag.hi._4_4_;
  a_01.lo._4_4_ = a.lo._4_4_;
  a_01.hi = lhs_real.hi;
  local_1b8 = iVar10;
  local_1b4 = iVar9;
  __multf3(a_01,b_01);
  a_02.lo._0_4_ = &local_168;
  local_17c = rhs_real.lo._4_4_;
  local_170 = (int)rhs_imag.lo;
  local_180 = (int)rhs_real.lo;
  local_184 = lhs_imag.hi._4_4_;
  local_188 = (int)lhs_imag.hi;
  local_16c = rhs_imag.lo._4_4_;
  local_174 = rhs_real.hi._4_4_;
  local_178 = (int)rhs_real.hi;
  a_02.lo._4_4_ = a.lo._4_4_;
  a_02.hi = lhs_imag.hi;
  a_02.hi._4_4_ = lhs_imag.hi._4_4_;
  iVar13 = (int)rhs_real.lo;
  uVar8 = rhs_real.lo._4_4_;
  iVar14 = (int)rhs_real.hi;
  iVar15 = rhs_real.hi._4_4_;
  __multf3(a_02,rhs_real);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_30 = local_1c0;
  a_03._0_4_ = &local_158;
  a_03._4_4_ = &local_48;
  a_03._8_4_ = &local_38;
  local_2c = local_1bc ^ 0x80000000;
  local_3c = local_1ec;
  local_40 = local_1f0;
  local_44 = local_1f4;
  local_34 = local_1c4;
  local_48 = local_1f8;
  local_38 = local_1c8;
  b_02._4_4_ = uVar8;
  b_02._0_4_ = iVar13;
  b_02._8_4_ = iVar14;
  b_02._12_4_ = iVar15;
  a_03._12_4_ = a_02.hi._4_4_;
  add_f128((f128)a_03,(f128)b_02);
  uVar5 = local_14c;
  iVar11 = local_150;
  iVar12 = local_154;
  a.lo._4_4_ = local_158;
  local_4c = local_18c;
  local_50 = local_190;
  a_04._0_4_ = &local_38;
  a_04._4_4_ = &local_58;
  a_04._8_4_ = &local_48;
  local_3c = local_15c;
  local_40 = local_160;
  local_44 = local_164;
  local_48 = local_168;
  local_54 = local_194;
  local_58 = local_198;
  b_03._4_4_ = uVar8;
  b_03._0_4_ = iVar13;
  b_03._8_4_ = iVar14;
  b_03._12_4_ = iVar15;
  a_04._12_4_ = a_02.hi._4_4_;
  add_f128((f128)a_04,(f128)b_03);
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  bVar1 = (uVar5 & 0x7fffffff) >> 0x10 < 0x7fff;
  if (iVar11 == 0 && (uVar5 & 0x7fffffff) == 0x7fff0000) {
    bVar1 = iVar12 == 0 && a.lo._4_4_ == 0;
  }
  if (bVar1) goto LAB_00060e70;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  bVar1 = (local_2c & 0x7fffffff) >> 0x10 < 0x7fff;
  if (local_30 == 0 && (local_2c & 0x7fffffff) == 0x7fff0000) {
    bVar1 = local_34 == 0 && local_38 == 0;
  }
  if (bVar1) goto LAB_00060e70;
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u128 remove_sign@[???] */
  if ((iVar10 == 0 && (int)lhs_imag.lo == 0) &&
      (iVar9 == 0 && (lhs_imag.lo._4_4_ & 0x7fffffff) == 0x7fff0000)) {
    uVar8 = 0x3fff0000;
    if (((int)lhs_imag.hi != 0 || (int)rhs_real.lo != 0) ||
        (lhs_imag.hi._4_4_ != 0 || (rhs_real.lo._4_4_ & 0x7fffffff) != 0x7fff0000)) {
      uVar8 = 0;
    }
    a_11._4_4_ = &__anon_973085192;
LAB_0006062c:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    rhs_real.lo._0_4_ = 0;
    uVar4 = rhs_imag.lo._4_4_ & 0x7fffffff ^ 0x7fff0000;
    bVar2 = 0x7fff0000 < (rhs_imag.lo._4_4_ & 0x7fffffff);
    if (uVar4 == 0) {
      bVar2 = (int)rhs_imag.lo != 0;
    }
    iVar9 = rhs_real.hi._4_4_;
    if (rhs_real.hi._4_4_ == 0) {
      iVar9 = (int)rhs_real.hi;
    }
    if ((int)rhs_imag.lo == 0 && uVar4 == 0) {
      bVar2 = iVar9 != 0;
    }
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    if (bVar2) {
      rhs_real.hi._4_4_ = 0;
      rhs_imag.lo._0_4_ = 0;
    }
                    /* Unresolved local var: u128 sign_bit_mask@[???]
                       Unresolved local var: u128 sgn@[???] */
    rhs_real.lo._4_4_ = uVar8 | rhs_real.lo._4_4_ & 0x80000000;
    lhs_imag.lo._4_4_ = a_11._4_4_[3] & 0x7fffffffU | lhs_imag.lo._4_4_ & 0x80000000;
    if (bVar2) {
      rhs_imag.lo._4_4_ = rhs_imag.lo._4_4_ & 0x80000000;
    }
    local_24c = a_11._4_4_[2];
    iVar9 = a_11._4_4_[1];
    iVar10 = *a_11._4_4_;
    bVar3 = (in_stack_00000044 & 0x7fffffff) >> 0x10 < 0x7fff;
    if (in_stack_00000040 == 0 && (in_stack_00000044 & 0x7fffffff) == 0x7fff0000) {
      bVar3 = rhs_imag.hi._4_4_ == 0 && (int)rhs_imag.hi == 0;
    }
    bVar1 = true;
    if (bVar2) {
      rhs_real.hi._0_4_ = 0;
    }
    local_21c = (int)rhs_imag.lo;
    if (bVar3) {
      lhs_imag.hi._0_4_ = 0;
      lhs_imag.hi._4_4_ = 0;
    }
    else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
      in_stack_00000044 = in_stack_00000044 & 0x80000000;
      lhs_imag.hi._0_4_ = 0;
      rhs_imag.hi._0_4_ = 0;
      rhs_imag.hi._4_4_ = 0;
      lhs_imag.hi._4_4_ = 0;
      local_270 = 0;
    }
  }
  else {
    bVar1 = false;
    if (((int)lhs_imag.hi == 0 && (int)rhs_real.lo == 0) &&
        (lhs_imag.hi._4_4_ == 0 && (rhs_real.lo._4_4_ & 0x7fffffff) == 0x7fff0000)) {
      uVar8 = 0x3fff0000;
      a_11._4_4_ = &__anon_973085124;
      goto LAB_0006062c;
    }
  }
                    /* Unresolved local var: u128 remove_sign@[???] */
  uVar8 = rhs_imag.lo._4_4_ & 0x7fffffff;
  uVar4 = in_stack_00000044 & 0x7fffffff;
  if (((int)rhs_real.hi == 0 && local_21c == 0) && (rhs_real.hi._4_4_ == 0 && uVar8 == 0x7fff0000))
  {
    uVar5 = 0x3fff0000;
    if (((int)rhs_imag.hi != 0 || local_270 != 0) || (rhs_imag.hi._4_4_ != 0 || uVar4 != 0x7fff0000)
       ) {
      uVar5 = 0;
    }
    a_11._4_4_ = &__anon_973085192;
LAB_000607b4:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    uVar8 = lhs_imag.lo._4_4_ & 0x7fffffff ^ 0x7fff0000;
    a.lo._4_4_ = iVar9;
    if (iVar9 == 0) {
      a.lo._4_4_ = iVar10;
    }
    local_270 = 0;
    bVar1 = 0x7fff0000 < (lhs_imag.lo._4_4_ & 0x7fffffff);
    if (uVar8 == 0) {
      bVar1 = local_24c != 0;
    }
    if (local_24c == 0 && uVar8 == 0) {
      bVar1 = a.lo._4_4_ != 0;
    }
    uVar7 = (uint)bVar1;
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
                    /* Unresolved local var: u128 sign_bit_mask@[???]
                       Unresolved local var: u128 sgn@[???] */
    if (uVar7 != 0) {
      local_24c = 0;
      lhs_imag.lo._4_4_ = lhs_imag.lo._4_4_ & 0x80000000;
    }
    bVar1 = (rhs_real.lo._4_4_ & 0x7fffffff) >> 0x10 < 0x7fff;
    if ((int)rhs_real.lo == 0 && (rhs_real.lo._4_4_ & 0x7fffffff) == 0x7fff0000) {
      bVar1 = lhs_imag.hi._4_4_ == 0 && (int)lhs_imag.hi == 0;
    }
    in_stack_00000044 = uVar5 | in_stack_00000044 & 0x80000000;
    if (uVar7 != 0) {
      iVar9 = 0;
      iVar10 = 0;
    }
    rhs_real.hi._0_4_ = *a_11._4_4_;
    rhs_imag.lo._4_4_ = a_11._4_4_[3] & 0x7fffffffU | rhs_imag.lo._4_4_ & 0x80000000;
    rhs_real.hi._4_4_ = a_11._4_4_[1];
    local_21c = a_11._4_4_[2];
    if (bVar1) {
      rhs_imag.hi._0_4_ = 0;
      rhs_imag.hi._4_4_ = 0;
    }
    else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
      rhs_real.lo._4_4_ = rhs_real.lo._4_4_ & 0x80000000;
      lhs_imag.hi._0_4_ = 0;
      lhs_imag.hi._4_4_ = 0;
      rhs_real.lo._0_4_ = 0;
      rhs_imag.hi._0_4_ = 0;
      rhs_imag.hi._4_4_ = 0;
    }
  }
  else {
    if (((int)rhs_imag.hi == 0 && local_270 == 0) && (rhs_imag.hi._4_4_ == 0 && uVar4 == 0x7fff0000)
       ) {
      uVar5 = 0x3fff0000;
      a_11._4_4_ = &__anon_973085124;
      goto LAB_000607b4;
    }
    if (bVar1) {
      uVar7 = local_30;
    }
    else {
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
      if (((((local_1f8 != 0 || local_1f0 != 0) ||
             (local_1f4 != 0 || (local_1ec & 0x7fffffff) != 0x7fff0000)) &&
           ((local_1c8 != 0 || local_1c0 != 0) ||
            (local_1c4 != 0 || (local_1bc & 0x7fffffff) != 0x7fff0000))) &&
          ((local_198 != 0 || local_190 != 0) ||
           (local_194 != 0 || (local_18c & 0x7fffffff) != 0x7fff0000))) &&
         ((local_168 != 0 || local_160 != 0) ||
          (local_164 != 0 || (local_15c & 0x7fffffff) != 0x7fff0000))) goto LAB_00060e70;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
      uVar5 = rhs_real.lo._4_4_ & 0x7fffffff ^ 0x7fff0000;
      a.lo._4_4_ = lhs_imag.hi._4_4_;
      if (lhs_imag.hi._4_4_ == 0) {
        a.lo._4_4_ = (int)lhs_imag.hi;
      }
      uVar7 = lhs_imag.lo._4_4_ & 0x7fffffff ^ 0x7fff0000;
      bVar1 = 0x7fff0000 < (rhs_real.lo._4_4_ & 0x7fffffff);
      if (uVar5 == 0) {
        bVar1 = (int)rhs_real.lo != 0;
      }
      if ((int)rhs_real.lo == 0 && uVar5 == 0) {
        bVar1 = a.lo._4_4_ != 0;
      }
      a.lo._4_4_ = iVar9;
      if (iVar9 == 0) {
        a.lo._4_4_ = iVar10;
      }
      iVar12 = rhs_real.hi._4_4_;
      if (rhs_real.hi._4_4_ == 0) {
        iVar12 = (int)rhs_real.hi;
      }
      if (bVar1) {
        rhs_real.lo._0_4_ = 0;
        lhs_imag.hi._4_4_ = 0;
        lhs_imag.hi._0_4_ = 0;
      }
      bVar2 = 0x7fff0000 < uVar8;
      if ((uVar8 ^ 0x7fff0000) == 0) {
        bVar2 = local_21c != 0;
      }
      bVar3 = 0x7fff0000 < (lhs_imag.lo._4_4_ & 0x7fffffff);
      if (uVar7 == 0) {
        bVar3 = local_24c != 0;
      }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if (local_24c == 0 && uVar7 == 0) {
        bVar3 = a.lo._4_4_ != 0;
      }
      uVar7 = (uint)bVar3;
      if (local_21c == 0 && (uVar8 ^ 0x7fff0000) == 0) {
        bVar2 = iVar12 != 0;
      }
      if (bVar1) {
        rhs_real.lo._4_4_ = rhs_real.lo._4_4_ & 0x80000000;
      }
      if (uVar7 != 0) {
        local_24c = 0;
      }
      if (bVar2) {
        local_21c = 0;
      }
      if (uVar7 != 0) {
        iVar9 = 0;
        iVar10 = 0;
      }
      if (bVar2) {
        rhs_real.hi._4_4_ = 0;
        rhs_real.hi._0_4_ = 0;
      }
      if (uVar7 != 0) {
        lhs_imag.lo._4_4_ = lhs_imag.lo._4_4_ & 0x80000000;
      }
      if (bVar2) {
        rhs_imag.lo._4_4_ = rhs_imag.lo._4_4_ & 0x80000000;
      }
      bVar1 = uVar4 >> 0x10 < 0x7fff;
      if (local_270 == 0 && uVar4 == 0x7fff0000) {
        bVar1 = rhs_imag.hi._4_4_ == 0 && (int)rhs_imag.hi == 0;
      }
      if (!bVar1) {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
        in_stack_00000044 = in_stack_00000044 & 0x80000000;
        rhs_imag.hi._0_4_ = 0;
        rhs_imag.hi._4_4_ = 0;
        local_270 = 0;
      }
    }
  }
  local_120 = local_21c;
  local_130 = local_24c;
  a_05.lo._0_4_ = &local_118;
  b_04.lo._4_4_ = lhs_imag.lo._4_4_;
  b_04.lo._0_4_ = local_24c;
  b_04.hi._0_4_ = (int)rhs_real.hi;
  b_04.hi._4_4_ = rhs_real.hi._4_4_;
  a_05.lo._4_4_ = uVar7;
  a_05.hi._4_4_ = iVar9;
  a_05.hi._0_4_ = iVar10;
  local_138 = iVar10;
  local_134 = iVar9;
  local_12c = lhs_imag.lo._4_4_;
  local_128 = (int)rhs_real.hi;
  local_124 = rhs_real.hi._4_4_;
  local_11c = rhs_imag.lo._4_4_;
  __multf3(a_05,b_04);
  a_06.lo._0_4_ = &local_e8;
  local_f0 = local_270;
  a_06.hi._4_4_ = lhs_imag.hi._4_4_;
  a_06.hi._0_4_ = (int)lhs_imag.hi;
  b_05.lo._4_4_ = rhs_real.lo._4_4_;
  b_05.lo._0_4_ = (int)rhs_real.lo;
  b_05.hi._0_4_ = (int)rhs_imag.hi;
  b_05.hi._4_4_ = rhs_imag.hi._4_4_;
  a_06.lo._4_4_ = uVar7;
  a.lo._4_4_ = (int)rhs_real.lo;
  uVar5 = rhs_real.lo._4_4_;
  iVar12 = (int)rhs_imag.hi;
  iVar11 = rhs_imag.hi._4_4_;
  local_108 = (int)lhs_imag.hi;
  local_104 = lhs_imag.hi._4_4_;
  local_100 = (int)rhs_real.lo;
  local_fc = rhs_real.lo._4_4_;
  local_f8 = (int)rhs_imag.hi;
  local_f4 = rhs_imag.hi._4_4_;
  local_ec = in_stack_00000044;
  __multf3(a_06,b_05);
  a_07._0_4_ = &local_38;
  a_07._4_4_ = &local_58;
  local_4c = local_10c;
  local_50 = local_110;
  local_54 = local_114;
  local_58 = local_118;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_3c = local_dc ^ 0x80000000;
  local_40 = local_e0;
  local_44 = local_e4;
  local_48 = local_e8;
  b_06._4_4_ = uVar5;
  b_06._0_4_ = a.lo._4_4_;
  b_06._8_4_ = iVar12;
  b_06._12_4_ = iVar11;
  a_07._8_8_ = CONCAT44(local_dc,&local_48) ^ 0x8000000000000000;
  add_f128((f128)a_07,(f128)b_06);
  local_cc = local_2c;
  local_d0 = local_30;
  local_d4 = local_34;
  local_d8 = local_38;
  a_08.lo._0_4_ = &local_158;
  b_07.hi._0_4_ = local_38;
  b_07.lo = 0x7fff000000000000;
  b_07.hi._4_4_ = local_34;
  a_08.lo._4_4_ = local_2c;
  a_08.hi = 0;
  uVar5 = local_2c;
  __multf3(a_08,b_07);
  local_b0 = local_270;
  a_09.lo._0_4_ = &local_a8;
  local_c0 = local_24c;
  a_09.hi._4_4_ = iVar9;
  a_09.hi._0_4_ = iVar10;
  b_08.lo._4_4_ = lhs_imag.lo._4_4_;
  b_08.lo._0_4_ = local_24c;
  b_08.hi._0_4_ = (int)rhs_imag.hi;
  b_08.hi._4_4_ = rhs_imag.hi._4_4_;
  a_09.lo._4_4_ = uVar5;
  local_c8 = iVar10;
  local_c4 = iVar9;
  local_bc = lhs_imag.lo._4_4_;
  local_b8 = (int)rhs_imag.hi;
  local_b4 = rhs_imag.hi._4_4_;
  local_ac = in_stack_00000044;
  __multf3(a_09,b_08);
  a_10.lo._0_4_ = &local_78;
  local_80 = local_21c;
  a_10.hi._4_4_ = lhs_imag.hi._4_4_;
  a_10.hi._0_4_ = (int)lhs_imag.hi;
  b_09.lo._4_4_ = rhs_real.lo._4_4_;
  b_09.lo._0_4_ = (int)rhs_real.lo;
  b_09.hi._0_4_ = (int)rhs_real.hi;
  b_09.hi._4_4_ = rhs_real.hi._4_4_;
  a_10.lo._4_4_ = local_21c;
  local_98 = (int)lhs_imag.hi;
  local_94 = lhs_imag.hi._4_4_;
  local_90 = (int)rhs_real.lo;
  local_8c = rhs_real.lo._4_4_;
  local_88 = (int)rhs_real.hi;
  local_84 = rhs_real.hi._4_4_;
  local_7c = rhs_imag.lo._4_4_;
  __multf3(a_10,b_09);
  a_11._0_4_ = &local_38;
  a_11._4_4_ = &local_58;
  a_11._8_4_ = &local_48;
  local_4c = local_9c;
  local_50 = local_a0;
  local_54 = local_a4;
  local_58 = local_a8;
  local_3c = local_6c;
  local_40 = local_70;
  local_44 = local_74;
  local_48 = local_78;
  b_10._4_4_ = rhs_real.lo._4_4_;
  b_10._0_4_ = (int)rhs_real.lo;
  b_10._8_4_ = (int)rhs_real.hi;
  b_10._12_4_ = rhs_real.hi._4_4_;
  a_11._12_4_ = local_6c;
  add_f128((f128)a_11,(f128)b_10);
  local_5c = local_2c;
  local_60 = local_30;
  local_64 = local_34;
  local_68 = local_38;
  b_11.hi._0_4_ = local_38;
  b_11.lo = 0x7fff000000000000;
  b_11.hi._4_4_ = local_34;
  a_12.lo._4_4_ = a_11._4_4_;
  a_12.lo._0_4_ = &local_148;
  a_12.hi = 0;
  __multf3(a_12,b_11);
  local_38 = local_148;
  local_2c = local_13c;
  local_30 = local_140;
  a.lo._4_4_ = local_158;
  local_34 = local_144;
  uVar5 = local_14c;
  iVar11 = local_150;
  iVar12 = local_154;
LAB_00060e70:
  piVar6[7] = local_2c;
  piVar6[6] = local_30;
  piVar6[5] = local_34;
  piVar6[4] = local_38;
  piVar6[3] = uVar5;
  piVar6[2] = iVar11;
  piVar6[1] = iVar12;
  *piVar6 = a.lo._4_4_;
  return;
}

