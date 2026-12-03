
void __multc3(compiler_rt_f128__struct_0_Abi__struct_1 lhs_real,
             compiler_rt_f128__struct_0_Abi__struct_1 lhs_imag,
             compiler_rt_f128__struct_0_Abi__struct_1 rhs_real,
             compiler_rt_f128__struct_0_Abi__struct_1 rhs_imag)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  int *piVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  int *piVar7;
  uint uVar8;
  undefined1 *puVar9;
  ulonglong *puVar10;
  int *piVar11;
  undefined1 in_q0 [16];
  undefined1 in_q1 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  compiler_rt_f128__struct_0_Abi__struct_1 a_06;
  int in_stack_00000030;
  uint in_stack_00000034;
  int local_194;
  int local_174;
  int local_170;
  uint local_16c;
  int local_168;
  int local_164;
  uint local_160;
  int local_140;
  int local_13c;
  int local_138;
  int local_134;
  int *local_130;
  int local_12c;
  int local_128;
  uint local_124;
  int local_120;
  int local_11c;
  int local_118;
  uint local_114;
  int local_10c;
  int local_108;
  int local_104;
  int local_100;
  uint local_fc;
  int local_f8;
  int iStack_f4;
  int iStack_f0;
  uint uStack_ec;
  int local_e8;
  int local_e4;
  int local_e0;
  uint local_dc;
  int local_d8;
  int local_d4;
  int local_d0;
  uint local_cc;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined1 local_b8 [8];
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  undefined1 local_a8 [16];
  undefined8 local_98;
  ulonglong uStack_90;
  int aiStack_88 [2];
  int aiStack_80 [2];
  int aiStack_78 [2];
  undefined8 local_70;
  undefined8 local_68;
  undefined8 local_60;
  ulonglong local_58;
  int local_50;
  int local_4c;
  int local_48;
  uint local_44;
  
  local_118 = lhs_real.hi._4_4_;
  local_134 = (int)lhs_real.hi;
  piVar3 = (int *)lhs_real.lo;
                    /* Unresolved local var: f128 c@[???]
                       Unresolved local var: f128 a@[???]
                       Unresolved local var: f128 ac@[???]
                       Unresolved local var: f128 b@[???]
                       Unresolved local var: f128 d@[???]
                       Unresolved local var: f128 ad@[???]
                       Unresolved local var: f128 bc@[???]
                       Unresolved local var: compiler_rt.Complex(f128) z@[???] */
  a.lo._0_4_ = &local_108;
  b.hi._0_4_ = (int)rhs_real.hi;
  b.lo = lhs_imag.lo;
  b.hi._4_4_ = rhs_real.hi._4_4_;
  a.lo._4_4_ = rhs_real.hi._4_4_;
  a.hi = lhs_real.hi;
  __multf3(a,b);
  a_00.lo._0_4_ = &local_f8;
  b_00.hi._0_4_ = (int)rhs_imag.hi;
  b_00.lo = rhs_real.lo;
  b_00.hi._4_4_ = rhs_imag.hi._4_4_;
  a_00.lo._4_4_ = rhs_real.lo._4_4_;
  a_00.hi = lhs_imag.hi;
  __multf3(a_00,b_00);
  local_168 = (int)lhs_imag.lo;
  local_16c = lhs_imag.lo._4_4_;
  a_01.lo._0_4_ = &local_e8;
  local_170 = (int)rhs_imag.hi;
  local_174 = rhs_imag.hi._4_4_;
  b_01.hi._0_4_ = (int)rhs_imag.hi;
  b_01.lo = lhs_imag.lo;
  b_01.hi._4_4_ = rhs_imag.hi._4_4_;
  a_01.lo._4_4_ = a_00.lo._4_4_;
  a_01.hi = lhs_real.hi;
  __multf3(a_01,b_01);
  local_164 = (int)rhs_real.lo;
  local_160 = rhs_real.lo._4_4_;
  local_138 = (int)rhs_real.hi;
  local_13c = (int)rhs_imag.lo;
  local_114 = rhs_imag.lo._4_4_;
  a_02.lo._0_4_ = &local_d8;
  local_140 = (int)lhs_imag.hi;
  a_02.lo._4_4_ = (int)lhs_imag.hi;
  a_02.hi = lhs_imag.hi;
  __multf3(a_02,rhs_real);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_58 = CONCAT44(uStack_ec,iStack_f0) ^ 0x8000000000000000;
  add_f128((f128)in_q0,(f128)in_q1);
  local_124 = local_44;
  local_120 = local_48;
  local_10c = local_4c;
  local_11c = local_50;
  add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  local_130 = aiStack_80;
  uVar8 = local_124 & 0x7fffffff;
  local_128 = local_50;
  local_12c = local_4c;
  iVar4 = local_48;
  uVar5 = local_44;
  if (uVar8 < 0x7fff0000 ||
      0x7fff0000 - uVar8 <
      (uint)((uint)-local_120 < (uint)((uint)-local_10c < (uint)(local_11c == 0)))) {
    piVar11 = aiStack_78;
    piVar7 = aiStack_88;
    goto LAB_0004ae48;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  if ((local_44 & 0x7fffffff) < 0x7fff0000 ||
      0x7fff0000 - (local_44 & 0x7fffffff) <
      (uint)((uint)-local_48 < (uint)((uint)-local_4c < (uint)(local_50 == 0)))) {
    piVar11 = aiStack_78;
    piVar7 = aiStack_88;
    goto LAB_0004ae48;
  }
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u128 remove_sign@[???] */
  uVar8 = 0x3fff0000;
  if ((local_134 == 0 && (int)lhs_imag.lo == 0) &&
      (local_118 == 0 && (lhs_imag.lo._4_4_ & 0x7fffffff) == 0x7fff0000)) {
    puVar9 = __anon_1006639173;
    if (((int)lhs_imag.hi != 0 || (int)rhs_real.lo != 0) ||
        (lhs_imag.hi._4_4_ != 0 || (rhs_real.lo._4_4_ & 0x7fffffff) != 0x7fff0000)) {
      uVar8 = 0;
    }
LAB_0004a664:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    local_134 = *(int *)puVar9;
    local_118 = *(int *)((int)puVar9 + 4);
    bVar1 = 0x7ffeffff < (rhs_imag.lo._4_4_ & 0x7fffffff);
    bVar2 = (uint)((uint)-(int)rhs_imag.lo <
                  (uint)((uint)-rhs_real.hi._4_4_ < (uint)((int)rhs_real.hi == 0))) <=
            0x7fff0000 - (rhs_imag.lo._4_4_ & 0x7fffffff);
                    /* Unresolved local var: u128 sign_bit_mask@[???]
                       Unresolved local var: u128 sgn@[???] */
    local_168 = *(int *)((int)puVar9 + 8);
    if (bVar1 && bVar2) {
      rhs_imag.lo._4_4_ = 0;
    }
    if (bVar1 && bVar2) {
      rhs_imag.lo._0_4_ = 0;
    }
    local_16c = *(uint *)((int)puVar9 + 0xc) & 0x7fffffff |
                (int)lhs_imag.lo._4_4_ >> 0x1f & 0x80000000U;
                    /* Unresolved local var: u128 sign_bit_mask@[???]
                       Unresolved local var: u128 sgn@[???] */
    if (bVar1 && bVar2) {
      rhs_real.hi._0_4_ = 0;
    }
    local_160 = uVar8 | (int)rhs_real.lo._4_4_ >> 0x1f & 0x80000000U;
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    if (bVar1 && bVar2) {
      rhs_real.hi._4_4_ = 0;
    }
    local_164 = 0;
    bVar1 = true;
    local_13c = (int)rhs_imag.lo;
    local_138 = (int)rhs_real.hi;
    local_114 = rhs_imag.lo._4_4_;
    if ((in_stack_00000034 & 0x7fffffff) < 0x7fff0000 ||
        0x7fff0000 - (in_stack_00000034 & 0x7fffffff) <
        (uint)((uint)-in_stack_00000030 <
              (uint)((uint)-rhs_imag.hi._4_4_ < (uint)((int)rhs_imag.hi == 0)))) {
      local_140 = 0;
      local_194 = 0;
    }
    else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
      in_stack_00000034 = 0;
      in_stack_00000030 = 0;
      local_140 = 0;
      local_194 = 0;
      local_170 = 0;
      local_174 = 0;
    }
  }
  else {
    if (((int)lhs_imag.hi == 0 && (int)rhs_real.lo == 0) &&
        (lhs_imag.hi._4_4_ == 0 && (rhs_real.lo._4_4_ & 0x7fffffff) == 0x7fff0000)) {
      puVar9 = __anon_1006639106;
      goto LAB_0004a664;
    }
    local_194 = lhs_imag.hi._4_4_;
    bVar1 = false;
  }
                    /* Unresolved local var: u128 remove_sign@[???] */
  iVar6 = local_174;
  local_114 = local_114 & 0x7fffffff;
  uVar8 = in_stack_00000034 & 0x7fffffff;
  if ((local_138 == 0 && local_13c == 0) && (rhs_real.hi._4_4_ == 0 && local_114 == 0x7fff0000)) {
    puVar9 = __anon_1006639173;
LAB_0004a870:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    uVar5 = local_16c & 0x7fffffff;
    bVar1 = (uint)((uint)-local_168 < (uint)((uint)-local_118 < (uint)(local_134 == 0))) <=
            0x7fff0000 - uVar5;
    local_138 = *(int *)puVar9;
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    if (0x7ffeffff < uVar5 && bVar1) {
      local_118 = 0;
      local_16c = local_16c & 0x80000000;
    }
    rhs_real.hi._4_4_ = *(int *)((int)puVar9 + 4);
    if (0x7ffeffff < uVar5 && bVar1) {
      local_134 = 0;
      local_168 = 0;
    }
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    bVar1 = (uint)-local_194 < (uint)(local_140 == 0);
    iVar6 = -(local_164 + (uint)!bVar1);
    if ((local_160 & 0x7fffffff) < 0x7fff0000 ||
        0x7fff0000 - (local_160 & 0x7fffffff) < (uint)((uint)-local_164 < (uint)bVar1)) {
      local_170 = 0;
      local_174 = 0;
    }
    else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
      local_160 = local_160 & 0x80000000;
      local_140 = 0;
      local_194 = 0;
      local_164 = 0;
      local_170 = 0;
      local_174 = 0;
    }
  }
  else {
    if ((local_170 == 0 && in_stack_00000030 == 0) && (local_174 == 0 && uVar8 == 0x7fff0000)) {
      puVar9 = __anon_1006639106;
      goto LAB_0004a870;
    }
    if (bVar1) {
      iVar6 = in_stack_00000030;
    }
    else {
                    /* Unresolved local var: u128 remove_sign@[???] */
      piVar11 = aiStack_78;
      piVar7 = aiStack_88;
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
      if (((((local_108 != 0 || local_100 != 0) ||
             (local_104 != 0 || (local_fc & 0x7fffffff) != 0x7fff0000)) &&
           ((local_f8 != 0 || iStack_f0 != 0) ||
            (iStack_f4 != 0 || (uStack_ec & 0x7fffffff) != 0x7fff0000))) &&
          ((local_e8 != 0 || local_e0 != 0) ||
           (local_e4 != 0 || (local_dc & 0x7fffffff) != 0x7fff0000))) &&
         ((local_d8 != 0 || local_d0 != 0) ||
          (local_d4 != 0 || (local_cc & 0x7fffffff) != 0x7fff0000))) goto LAB_0004ae48;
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
      if (0x7ffeffff < (local_160 & 0x7fffffff) &&
          (uint)((uint)-local_164 < (uint)((uint)-local_194 < (uint)(local_140 == 0))) <=
          0x7fff0000 - (local_160 & 0x7fffffff)) {
        local_140 = 0;
        local_160 = local_160 & 0x80000000;
        local_194 = 0;
        local_164 = 0;
      }
      if (0x7ffeffff < (local_16c & 0x7fffffff) &&
          (uint)((uint)-local_168 < (uint)((uint)-local_118 < (uint)(local_134 == 0))) <=
          0x7fff0000 - (local_16c & 0x7fffffff)) {
        local_16c = local_16c & 0x80000000;
        local_118 = 0;
        local_134 = 0;
        local_168 = 0;
      }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if (0x7ffeffff < local_114 &&
          (uint)((uint)-local_13c < (uint)((uint)-rhs_real.hi._4_4_ < (uint)(local_138 == 0))) <=
          0x7fff0000 - local_114) {
        local_138 = 0;
        rhs_real.hi._4_4_ = 0;
      }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if (!(uVar8 < 0x7fff0000 ||
           0x7fff0000 - uVar8 <
           (uint)((uint)-in_stack_00000030 < (uint)((uint)-local_174 < (uint)(local_170 == 0))))) {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
        local_170 = 0;
        local_174 = 0;
      }
    }
  }
  b_02.lo._4_4_ = local_16c;
  b_02.lo._0_4_ = local_168;
  b_02.hi._0_4_ = local_138;
  b_02.hi._4_4_ = rhs_real.hi._4_4_;
  a_03.lo._4_4_ = iVar6;
  a_03.lo._0_4_ = &local_c8;
  a_03.hi._4_4_ = local_118;
  a_03.hi._0_4_ = local_134;
  __multf3(a_03,b_02);
  b_03.lo._4_4_ = local_160;
  b_03.lo._0_4_ = local_164;
  b_03.hi._0_4_ = local_170;
  b_03.hi._4_4_ = local_174;
  a_04.lo._4_4_ = a_03.lo._4_4_;
  a_04.lo._0_4_ = local_b8;
  a_04.hi._4_4_ = local_194;
  a_04.hi._0_4_ = local_140;
  __multf3(a_04,b_03);
  puVar9 = (undefined1 *)&local_50;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_70 = local_c8;
  local_68 = uStack_c0;
  local_58 = CONCAT44(uStack_ac,uStack_b0) ^ 0x8000000000000000;
  add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aAbs@[???] */
  uVar5 = local_44 & 0x7fffffff;
  if (uVar5 < 0x7fff0000 ||
      0x7fff0000 - uVar5 < (uint)((uint)-local_48 < (uint)((uint)-local_4c < (uint)(local_50 == 0)))
     ) {
    if ((local_50 != 0 || local_48 != 0) || (local_4c != 0 || uVar5 != 0)) {
      puVar10 = (ulonglong *)&local_48;
      uVar5 = local_44 & 0x80000000 | 0x7fff0000;
      iVar4 = 0;
      local_11c = 0;
      local_10c = 0;
      goto LAB_0004acf0;
    }
    local_11c = 0;
    puVar9 = __anon_1006639909;
    local_10c = 0;
  }
  else {
    puVar9 = (undefined1 *)&local_60;
    uVar5 = local_44 | 0x8000;
    puVar10 = &local_58;
    local_10c = local_4c;
    iVar4 = local_48;
    local_11c = local_50;
LAB_0004acf0:
    *(int *)puVar10 = iVar4;
    *(uint *)((int)puVar10 + 4) = uVar5;
  }
  local_120 = *(int *)((int)puVar9 + 8);
  a_05.lo._4_4_ = *(uint *)((int)puVar9 + 0xc);
  b_04.lo._4_4_ = local_16c;
  b_04.lo._0_4_ = local_168;
  b_04.hi._0_4_ = local_170;
  b_04.hi._4_4_ = local_174;
  a_05.lo._0_4_ = local_a8;
  a_05.hi._4_4_ = local_118;
  a_05.hi._0_4_ = local_134;
  __multf3(a_05,b_04);
  b_05.lo._4_4_ = local_160;
  b_05.lo._0_4_ = local_164;
  b_05.hi._0_4_ = local_138;
  b_05.hi._4_4_ = rhs_real.hi._4_4_;
  a_06.lo._4_4_ = a_05.lo._4_4_;
  a_06.lo._0_4_ = &local_98;
  a_06.hi._4_4_ = local_194;
  a_06.hi._0_4_ = local_140;
  __multf3(a_06,b_05);
  puVar9 = (undefined1 *)&local_50;
  local_60 = local_98;
  local_58 = uStack_90;
  add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aAbs@[???] */
  uVar5 = local_44 & 0x7fffffff;
  if (uVar5 < 0x7fff0000 ||
      0x7fff0000 - uVar5 < (uint)((uint)-local_48 < (uint)((uint)-local_4c < (uint)(local_50 == 0)))
     ) {
    if ((local_50 != 0 || local_48 != 0) || (local_4c != 0 || uVar5 != 0)) {
      puVar10 = (ulonglong *)&local_48;
      uVar5 = local_44 & 0x80000000 | 0x7fff0000;
      local_48 = 0;
      local_128 = 0;
      local_12c = 0;
      goto LAB_0004ae14;
    }
    local_128 = 0;
    puVar9 = __anon_1006639909;
    local_12c = 0;
  }
  else {
    puVar9 = (undefined1 *)&local_60;
    uVar5 = local_44 | 0x8000;
    puVar10 = &local_58;
    local_128 = local_50;
    local_12c = local_4c;
LAB_0004ae14:
    *(int *)puVar10 = local_48;
    *(uint *)((int)puVar10 + 4) = uVar5;
  }
  piVar11 = &local_50;
  piVar7 = (int *)&local_70;
  local_130 = (int *)&local_60;
  iVar4 = *(int *)((int)puVar9 + 8);
  uVar5 = *(uint *)((int)puVar9 + 0xc);
  local_124 = a_05.lo._4_4_;
LAB_0004ae48:
  *piVar7 = iVar4;
  piVar7[1] = uVar5;
  *local_130 = local_128;
  local_130[1] = local_12c;
  piVar3[2] = local_120;
  piVar3[3] = local_124;
  piVar3[4] = local_128;
  *piVar11 = local_120;
  piVar11[1] = local_124;
  piVar3[5] = local_12c;
  piVar3[6] = iVar4;
  piVar3[7] = uVar5;
  *piVar3 = local_11c;
  piVar3[1] = local_10c;
  return;
}

