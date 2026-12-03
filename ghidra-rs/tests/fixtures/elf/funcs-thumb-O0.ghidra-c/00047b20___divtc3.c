
void __divtc3(compiler_rt_f128__struct_0_Abi__struct_1 lhs_real,
             compiler_rt_f128__struct_0_Abi__struct_1 rhs_real,
             compiler_rt_f128__struct_0_Abi__struct_1 rhs_imag)

{
  u64 uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  ulonglong uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  ulonglong uVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  compiler_rt_f128__struct_0_Abi__struct_1 b_06;
  compiler_rt_f128__struct_0_Abi__struct_1 b_07;
  compiler_rt_f128__struct_0_Abi__struct_1 b_08;
  compiler_rt_f128__struct_0_Abi__struct_1 b_09;
  compiler_rt_f128__struct_0_Abi__struct_1 b_10;
  u64 uVar4;
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint extraout_r1;
  undefined4 extraout_r1_00;
  undefined4 extraout_r1_01;
  uint *puVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  int iVar20;
  uint uVar21;
  int iVar22;
  int *piVar23;
  uint *puVar24;
  uint uVar25;
  bool bVar26;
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
  compiler_rt_f128__struct_0_Abi__struct_1 a_07;
  compiler_rt_f128__struct_0_Abi__struct_1 a_08;
  compiler_rt_f128__struct_0_Abi__struct_1 a_09;
  compiler_rt_f128__struct_0_Abi__struct_1 a_10;
  compiler_rt_f128__struct_0_Abi__struct_1 a_11;
  compiler_rt_f128__struct_0_Abi__struct_1 a_12;
  compiler_rt_f128__struct_0_Abi__struct_1 a_13;
  compiler_rt_f128__struct_0_Abi__struct_1 a_14;
  compiler_rt_f128__struct_0_Abi__struct_1 a_15;
  compiler_rt_f128__struct_0_Abi__struct_1 a_16;
  uint in_stack_00000020;
  uint in_stack_00000024;
  uint in_stack_00000028;
  uint in_stack_0000002c;
  uint in_stack_00000030;
  uint in_stack_00000034;
  undefined1 auStack_1f6 [10];
  int local_1ec;
  uint local_1c8;
  uint local_1b8;
  uint local_1b4;
  uint local_1b0;
  uint local_19c;
  uint local_188;
  uint local_184;
  uint local_180;
  uint local_17c;
  uint local_168;
  uint local_164;
  uint local_160;
  uint local_15c;
  undefined1 local_158 [16];
  undefined8 local_148;
  undefined8 uStack_140;
  undefined1 local_138 [16];
  undefined8 local_128;
  undefined8 uStack_120;
  undefined1 auStack_118 [16];
  uint local_108;
  uint local_104;
  uint local_100;
  uint local_fc;
  undefined8 local_f8;
  undefined8 uStack_f0;
  uint local_e8;
  uint uStack_e4;
  uint uStack_e0;
  uint uStack_dc;
  undefined1 auStack_d8 [16];
  uint local_c8;
  uint local_c4;
  uint local_c0;
  uint local_bc;
  uint local_b8;
  uint local_b4;
  uint local_b0;
  uint local_ac;
  uint local_a8;
  uint uStack_a4;
  uint local_a0;
  uint uStack_9c;
  undefined1 local_98 [16];
  uint local_88;
  uint uStack_84;
  uint uStack_80;
  uint uStack_7c;
  undefined8 local_78;
  undefined8 uStack_70;
  uint local_68;
  uint uStack_64;
  uint uStack_60;
  uint uStack_5c;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 local_40;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  uVar14 = lhs_real.hi._4_4_;
  iVar17 = (int)lhs_real.hi;
  puVar11 = (uint *)lhs_real.lo;
                    /* Unresolved local var: f128 c@[???]
                       Unresolved local var: f128 d@[???]
                       Unresolved local var: f128 a@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f128 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f128) result@[???] */
  local_48 = rhs_imag.hi;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  local_2c = in_stack_00000034 & 0x7fffffff;
  local_19c = in_stack_0000002c;
  local_34 = in_stack_0000002c;
  uVar15 = in_stack_00000024 & 0x7fffffff;
  local_30 = in_stack_00000030;
  local_38 = in_stack_00000028;
  local_40 = CONCAT44(in_stack_00000024,in_stack_00000020) & 0x7fffffffffffffff;
  if (uVar15 < 0x7fff0000 ||
      0x7fff0000 - uVar15 <
      (uint)(-in_stack_00000020 < (uint)(-rhs_imag.hi._4_4_ < (uint)((uint)rhs_imag.hi == 0)))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    if (local_2c < 0x7fff0000 ||
        0x7fff0000 - local_2c <
        (uint)(-in_stack_00000030 < (uint)(-in_stack_0000002c < (uint)(in_stack_00000028 == 0)))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if (((in_stack_00000028 == 0 && (uint)rhs_imag.hi == 0) &&
          (in_stack_00000030 == 0 && in_stack_00000020 == 0)) &&
          ((in_stack_0000002c == 0 && rhs_imag.hi._4_4_ == 0) && (local_2c == 0 && uVar15 == 0))) {
        puVar24 = (uint *)(DAT_000489c0 + 0x47c1c);
      }
      else if (local_2c < uVar15 ||
               uVar15 - local_2c <
               (uint)(in_stack_00000030 < in_stack_00000020 ||
                     in_stack_00000020 - in_stack_00000030 <
                     (uint)(in_stack_0000002c < rhs_imag.hi._4_4_ ||
                           rhs_imag.hi._4_4_ - in_stack_0000002c <
                           (uint)(in_stack_00000028 <= (uint)rhs_imag.hi)))) {
        puVar24 = (uint *)(DAT_000489cc + 0x47c50);
        if (((uint)rhs_imag.hi == in_stack_00000028 && in_stack_00000020 == in_stack_00000030) &&
            (rhs_imag.hi._4_4_ == in_stack_0000002c && uVar15 == local_2c)) {
          puVar24 = (uint *)(DAT_000489c8 + 0x47c48);
        }
      }
      else {
        puVar24 = (uint *)(DAT_000489c4 + 0x47c10);
      }
      puVar16 = &local_38;
      if ((~*puVar24 & 0x80000000) != 0 || (~puVar24[1] & 1) != 0) {
        puVar16 = (uint *)&local_48;
      }
    }
    else {
      puVar16 = (uint *)&local_48;
    }
  }
  else {
    puVar16 = &local_38;
  }
  uVar25 = *puVar16;
  uVar15 = puVar16[1];
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???] */
  uVar12 = puVar16[2];
  uVar18 = puVar16[3] & 0x7fffffff;
  uVar19 = (uint)rhs_imag.hi;
  uVar21 = rhs_imag.hi._4_4_;
  if (uVar18 >> 0x10 == 0x7fff) {
    uVar13 = -uVar15;
    uVar15 = -(uVar15 + (uVar25 != 0));
    local_1ec = 0x7fffffff;
    if (0x7ffeffff < uVar18 &&
        (uint)(-uVar12 < (uint)(uVar13 < (uVar25 == 0))) <= 0x7fff0000 - uVar18) {
      local_1ec = -0x80000000;
    }
    if (1 < local_1ec + 0x80000001U) goto LAB_00047d6c;
LAB_00047d34:
    local_180 = in_stack_00000020;
  }
  else {
    uVar13 = uVar18 >> 0x10;
    if (uVar13 == 0) {
      if ((uVar25 != 0 || uVar12 != 0) || (uVar15 != 0 || uVar18 != 0)) {
        iVar22 = LZCOUNT(uVar12) + 0x20;
        if (uVar18 != 0) {
          iVar22 = LZCOUNT(uVar18);
        }
        iVar20 = LZCOUNT(uVar25) + 0x20;
        if (uVar15 != 0) {
          iVar20 = LZCOUNT(uVar15);
        }
        if (uVar12 == 0 && uVar18 == 0) {
          iVar22 = iVar20 + 0x40;
        }
        local_1ec = -iVar22 + -0x3fef;
        uVar13 = -iVar22 + 0x7fffc012;
        goto joined_r0x00047d68;
      }
      local_1ec = -0x80000000;
      local_180 = in_stack_00000020;
    }
    else {
      local_1ec = uVar13 - 0x3fff;
      uVar13 = uVar13 + 0x7fffc002;
joined_r0x00047d68:
      if (uVar13 < 2) goto LAB_00047d34;
LAB_00047d6c:
      ldexp__func_48((f128)in_q0,(i32)&local_188);
      ldexp__func_48((f128)in_q0,(i32)&local_168);
      local_19c = local_164;
      uVar15 = extraout_r1;
      uVar19 = local_188;
      uVar21 = local_184;
      in_stack_00000024 = local_17c;
      in_stack_00000034 = local_15c;
      in_stack_00000028 = local_168;
      in_stack_00000030 = local_160;
    }
  }
  a.lo._0_4_ = local_158;
  b.lo._4_4_ = in_stack_00000024;
  b.lo._0_4_ = local_180;
  b.hi._0_4_ = uVar19;
  b.hi._4_4_ = uVar21;
  a.lo._4_4_ = uVar15;
  a.hi._4_4_ = uVar21;
  a.hi._0_4_ = uVar19;
  __multf3(a,b);
  b_00.lo._4_4_ = in_stack_00000034;
  b_00.lo._0_4_ = in_stack_00000030;
  b_00.hi._0_4_ = in_stack_00000028;
  b_00.hi._4_4_ = local_19c;
  a_00.lo._4_4_ = a.lo._4_4_;
  a_00.lo._0_4_ = &local_148;
  a_00.hi._4_4_ = local_19c;
  a_00.hi._0_4_ = in_stack_00000028;
  __multf3(a_00,b_00);
  local_48 = local_148;
  local_40 = uStack_140;
  add_f128((f128)in_q0,(f128)in_q1);
  uVar25 = local_2c;
  uVar18 = local_30;
  uVar12 = local_34;
  uVar15 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  uVar4 = lhs_real.hi;
  uVar2 = rhs_real.lo;
  b_01.hi._0_4_ = uVar19;
  b_01.lo = uVar2;
  b_01.hi._4_4_ = uVar21;
  a_01.lo._4_4_ = extraout_r1_00;
  a_01.lo._0_4_ = local_138;
  a_01.hi = uVar4;
  __multf3(a_01,b_01);
  uVar3 = rhs_imag.lo;
  b_02.hi._0_4_ = in_stack_00000028;
  b_02.lo = uVar3;
  b_02.hi._4_4_ = local_19c;
  a_02.lo._4_4_ = a_01.lo._4_4_;
  a_02.lo._0_4_ = &local_128;
  uVar1 = rhs_real.hi;
  a_02.hi = uVar1;
  __multf3(a_02,b_02);
  local_48 = local_128;
  local_40 = uStack_120;
  add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_03.hi._4_4_ = local_34;
  a_03.hi._0_4_ = local_38;
  b_03.lo._4_4_ = local_2c;
  b_03.lo._0_4_ = local_30;
  b_03.hi._0_4_ = uVar15;
  b_03.hi._4_4_ = uVar12;
  a_03.lo._4_4_ = local_2c;
  a_03.lo._0_4_ = auStack_118;
  __divtf3(a_03,b_03);
  ldexp__func_48((f128)in_q0,(i32)&local_108);
  local_1b0 = local_108;
  local_1b4 = local_104;
  local_1b8 = local_100;
  b_04.hi._0_4_ = uVar19;
  b_04.lo = uVar3;
  b_04.hi._4_4_ = uVar21;
  a_04.lo._4_4_ = extraout_r1_01;
  a_04.lo._0_4_ = &local_f8;
  a_04.hi = uVar1;
  __multf3(a_04,b_04);
  a_05.lo._4_4_ = auStack_1f6 + -6;
  b_05.hi._0_4_ = in_stack_00000028;
  b_05.lo = uVar2;
  b_05.hi._4_4_ = local_19c;
  a_05.lo._0_4_ = &local_e8;
  a_05.hi = uVar4;
  __multf3(a_05,b_05);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_58 = local_f8;
  uStack_50 = uStack_f0;
  local_48 = CONCAT44(uStack_e4 ^ DAT_00048360._4_4_,local_e8 ^ (uint)DAT_00048360);
  local_40 = CONCAT44(uStack_dc ^ DAT_00048368._4_4_,uStack_e0 ^ (uint)DAT_00048368);
  add_f128((f128)in_q0,(f128)in_q1);
  a_06.lo._4_4_ = auStack_1f6 + -6;
  a_06.hi._4_4_ = local_34;
  a_06.hi._0_4_ = local_38;
  b_06.lo._4_4_ = local_2c;
  b_06.lo._0_4_ = local_30;
  b_06.hi._0_4_ = uVar15;
  b_06.hi._4_4_ = uVar12;
  a_06.lo._0_4_ = auStack_d8;
  __divtf3(a_06,b_06);
  ldexp__func_48((f128)in_q0,(i32)&local_c8);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  local_1c8 = local_fc;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  if (((local_fc & 0x7fffffff) < 0x7fff0000 ||
       0x7fff0000 - (local_fc & 0x7fffffff) <
       (uint)(-local_100 < (uint)(-local_104 < (uint)(local_108 == 0)))) ||
     ((local_bc & 0x7fffffff) < 0x7fff0000 ||
      0x7fff0000 - (local_bc & 0x7fffffff) <
      (uint)(-local_c0 < (uint)(-local_c4 < (uint)(local_c8 == 0))))) goto LAB_00048184;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???] */
  uVar13 = uVar25 & 0x7fffffff;
  if (uVar13 < 0x7fff0000 ||
      0x7fff0000 - uVar13 < (uint)(-uVar18 < (uint)(-uVar12 < (uint)(uVar15 == 0)))) {
    if ((uVar15 == 0 && uVar18 == 0) && (uVar12 == 0 && uVar13 == 0)) {
      piVar23 = (int *)(DAT_000489d4 + 0x481f8);
    }
    else {
      piVar23 = (int *)(DAT_000489dc + 0x481e8);
      if ((int)uVar25 < 0) {
        piVar23 = (int *)(DAT_000489d8 + 0x481e4);
      }
    }
  }
  else {
    piVar23 = (int *)(DAT_000489d0 + 0x48178);
  }
  uVar15 = rhs_real.lo._4_4_ & 0x7fffffff;
  if (((piVar23[1] & 1U) == 0) || (*piVar23 != 0)) {
    uVar15 = uVar14 | uVar15 ^ 0x7fff0000;
    if ((iVar17 == 0 && (int)rhs_real.lo == 0) && uVar15 == 0) {
                    /* Unresolved local var: u128 remove_sign@[???] */
      if ((~in_stack_00000024 & 0x7fff0000) != 0) {
        uVar15 = 0x3fff0000;
LAB_000483b0:
                    /* Unresolved local var: u128 remove_sign@[???] */
        if ((~in_stack_00000034 & 0x7fff0000) != 0) {
                    /* Unresolved local var: f128 boxed_a@[???]
                       Unresolved local var: f128 boxed_b@[???]
                       Unresolved local var: u128 sign_bit_mask@[???]
                       Unresolved local var: u128 sgn@[???] */
          a_11.lo._4_4_ = uVar15 | rhs_real.lo._4_4_ & 0x80000000;
          auVar7._4_4_ = uVar19;
          auVar7._0_4_ = a_11.lo._4_4_;
          auVar7._8_4_ = uVar21;
          auVar7._12_4_ = 0;
          a_11.lo._0_4_ = local_98;
          a_11.hi = 0;
          __multf3(a_11,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar7 << 0x20));
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 sgn@[???] */
          uVar15 = rhs_imag.lo._4_4_ & 0x80000000;
          a_12.lo._4_4_ = rhs_real.hi._4_4_ | rhs_imag.lo._4_4_ & 0x7fffffff ^ 0x7fff0000;
          if (((int)rhs_real.hi == 0 && (int)rhs_imag.lo == 0) && a_12.lo._4_4_ == 0) {
            uVar15 = uVar15 | 0x3fff0000;
          }
          auVar8._4_4_ = in_stack_00000028;
          auVar8._0_4_ = uVar15;
          auVar8._8_4_ = local_19c;
          auVar8._12_4_ = 0;
          a_12.lo._0_4_ = &local_88;
          a_12.hi = 0;
          __multf3(a_12,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar8 << 0x20));
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          puVar24 = &local_38;
          local_48 = CONCAT44(uStack_84 ^ DAT_000489b0._4_4_,local_88 ^ (uint)DAT_000489b0);
          local_40 = CONCAT44(uStack_7c ^ DAT_000489b8._4_4_,uStack_80 ^ (uint)DAT_000489b8);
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
          uVar14 = local_2c & 0x7fffffff;
          if (uVar14 < 0x7fff0000 ||
              0x7fff0000 - uVar14 < (uint)(-local_30 < (uint)(-local_34 < (uint)(local_38 == 0)))) {
            if ((local_38 != 0 || local_30 != 0) || (local_34 != 0 || uVar14 != 0)) {
              puVar16 = &local_30;
              local_1b0 = 0;
              uVar12 = local_2c & 0x80000000 | 0x7fff0000;
              local_1b4 = 0;
              uVar14 = 0;
              goto LAB_000486c0;
            }
            puVar24 = (uint *)(DAT_000489e0 + 0x48980);
            local_1b0 = 0;
            local_1b4 = 0;
          }
          else {
            puVar24 = (uint *)&local_48;
            uVar12 = local_2c | 0x8000;
            puVar16 = (uint *)&local_40;
            uVar14 = local_30;
            local_1b0 = local_38;
            local_1b4 = local_34;
LAB_000486c0:
            *puVar16 = uVar14;
            puVar16[1] = uVar12;
          }
          local_1c8 = puVar24[3];
          local_1b8 = puVar24[2];
          a_13.lo._4_4_ = auStack_1f6 + -10;
          auVar9._4_4_ = uVar19;
          auVar9._0_4_ = uVar15;
          auVar9._8_4_ = uVar21;
          auVar9._12_4_ = 0;
          a_13.lo._0_4_ = &local_78;
          a_13.hi = 0;
          __multf3(a_13,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar9 << 0x20));
          auVar10._4_4_ = in_stack_00000028;
          auVar10._0_4_ = a_11.lo._4_4_;
          auVar10._8_4_ = local_19c;
          auVar10._12_4_ = 0;
          a_14.lo._4_4_ = a_13.lo._4_4_;
          a_14.lo._0_4_ = &local_68;
          a_14.hi = 0;
          __multf3(a_14,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar10 << 0x20));
          puVar24 = &local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          local_58 = local_78;
          uStack_50 = uStack_70;
          local_48 = CONCAT44(uStack_64 ^ DAT_000489b0._4_4_,local_68 ^ (uint)DAT_000489b0);
          local_40 = CONCAT44(uStack_5c ^ DAT_000489b8._4_4_,uStack_60 ^ (uint)DAT_000489b8);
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
          uVar15 = local_2c & 0x7fffffff;
          if (uVar15 < 0x7fff0000 ||
              0x7fff0000 - uVar15 < (uint)(-local_30 < (uint)(-local_34 < (uint)(local_38 == 0)))) {
            if ((local_38 == 0 && local_30 == 0) && (local_34 == 0 && uVar15 == 0)) {
              local_c8 = 0;
              local_c4 = 0;
              local_c0 = *(uint *)(&UNK_000489a8 + DAT_000489e4);
              local_bc = *(uint *)(&UNK_000489ac + DAT_000489e4);
              goto LAB_00048184;
            }
            puVar16 = &local_30;
            uVar15 = local_2c & 0x80000000 | 0x7fff0000;
            local_c8 = 0;
            local_c4 = 0;
            local_30 = 0;
          }
          else {
            puVar16 = (uint *)&local_40;
            uVar15 = local_2c | 0x8000;
            puVar24 = (uint *)&local_48;
            local_c8 = local_38;
            local_c4 = local_34;
          }
          *puVar16 = local_30;
          puVar16[1] = uVar15;
          local_c0 = puVar24[2];
          local_bc = puVar24[3];
          goto LAB_00048184;
        }
      }
    }
    else {
      uVar15 = rhs_real.hi._4_4_ | rhs_imag.lo._4_4_ & 0x7fffffff ^ 0x7fff0000;
      if ((((int)rhs_real.hi == 0 && (int)rhs_imag.lo == 0) && uVar15 == 0) &&
         (uVar15 = 0, (in_stack_00000024 & 0x7fff0000) != 0x7fff0000)) goto LAB_000483b0;
    }
  }
  else {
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
    if ((uVar15 < 0x7fff0000 ||
         0x7fff0000 - uVar15 <
         (uint)((uint)-(int)rhs_real.lo < (uint)(-uVar14 < (uint)(iVar17 == 0)))) ||
       (bVar26 = -rhs_real.hi._4_4_ < (uint)((int)rhs_real.hi == 0),
       uVar15 = -((int)rhs_imag.lo + (uint)!bVar26),
       (rhs_imag.lo._4_4_ & 0x7fffffff) < 0x7fff0000 ||
       0x7fff0000 - (rhs_imag.lo._4_4_ & 0x7fffffff) <
       (uint)((uint)-(int)rhs_imag.lo < (uint)bVar26))) {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
      a_07.lo._0_4_ = &local_b8;
      auVar5._8_4_ = uVar14;
      auVar5._0_8_ = CONCAT44(iVar17,in_stack_00000024) & 0xffffffff80000000 | 0x7fff0000;
      auVar5._12_4_ = 0;
      a_07.lo._4_4_ = 0xffffffff;
      a_07.hi = 0;
      __multf3(a_07,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar5 << 0x20));
      auVar6._8_4_ = rhs_real.hi._4_4_;
      auVar6._0_8_ = CONCAT44((int)rhs_real.hi,in_stack_00000024) & 0xffffffff80000000 | 0x7fff0000;
      auVar6._12_4_ = 0;
      a_08.lo._4_4_ = a_07.lo._4_4_;
      a_08.lo._0_4_ = &local_a8;
      a_08.hi = 0;
      __multf3(a_08,(compiler_rt_f128__struct_0_Abi__struct_1)(auVar6 << 0x20));
      local_1c8 = local_ac;
      local_1b0 = local_b8;
      local_1b8 = local_b0;
      local_1b4 = local_b4;
      local_c0 = local_a0;
      local_bc = uStack_9c;
      local_c8 = local_a8;
      local_c4 = uStack_a4;
      goto LAB_00048184;
    }
  }
  if (local_1ec != 0x7fffffff) goto LAB_00048184;
  uVar14 = rhs_real.lo._4_4_ & 0x7fff0000;
  bVar26 = uVar14 == 0x7fff0000;
  if (!bVar26) {
    uVar14 = rhs_imag.lo._4_4_ & 0x7fff0000;
    uVar15 = rhs_imag.lo._4_4_;
  }
  if (bVar26 || uVar14 == 0x7fff0000) goto LAB_00048184;
                    /* Unresolved local var: f128 boxed_c@[???]
                       Unresolved local var: f128 boxed_d@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
  a_09.lo._4_4_ = uVar21 | in_stack_00000024 & 0x7fffffff ^ 0x7fff0000;
                    /* Unresolved local var: u128 sgn@[???] */
  b_07.hi = 0;
  b_07.lo = uVar2;
  a_09.lo._0_4_ = local_98;
  a_09.hi = uVar4;
  __multf3(a_09,b_07);
                    /* Unresolved local var: u128 remove_sign@[???] */
  a_10.lo._4_4_ = local_19c | in_stack_00000034 & 0x7fffffff ^ 0x7fff0000;
  b_08.lo._4_4_ = uVar15;
  b_08.lo._0_4_ = (int)rhs_imag.lo;
  b_08.hi = 0;
  a_10.lo._0_4_ = &local_88;
  a_10.hi = uVar1;
  __multf3(a_10,b_08);
  puVar24 = &local_38;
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
  uVar15 = local_2c & 0x7fffffff;
  if (uVar15 < 0x7fff0000 ||
      0x7fff0000 - uVar15 < (uint)(-local_30 < (uint)(-local_34 < (uint)(local_38 == 0)))) {
    if ((local_38 != 0 || local_30 != 0) || (local_34 != 0 || uVar15 != 0x7fff0000)) {
      puVar16 = &local_30;
      uVar14 = local_2c & 0x80000000;
      uVar15 = 0;
      local_1b0 = 0;
      local_1b4 = 0;
      goto LAB_00048820;
    }
    local_1b0 = 0;
    puVar24 = (uint *)(DAT_000489e8 + 0x4868c);
    local_1b4 = 0;
  }
  else {
    puVar24 = (uint *)&local_48;
    uVar14 = local_2c | 0x8000;
    puVar16 = (uint *)&local_40;
    uVar15 = local_30;
    local_1b4 = local_34;
    local_1b0 = local_38;
LAB_00048820:
    *puVar16 = uVar15;
    puVar16[1] = uVar14;
  }
  local_1c8 = puVar24[3];
  a_15.lo._4_4_ = puVar24[2];
  b_09.hi = 0;
  b_09.lo = uVar3;
  a_15.lo._0_4_ = &local_78;
  a_15.hi = uVar1;
  __multf3(a_15,b_09);
  b_10.hi = 0;
  b_10.lo = uVar2;
  a_16.lo._4_4_ = a_15.lo._4_4_;
  a_16.lo._0_4_ = &local_68;
  a_16.hi = uVar4;
  __multf3(a_16,b_10);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  puVar24 = &local_38;
  local_58 = local_78;
  uStack_50 = uStack_70;
  local_48 = CONCAT44(uStack_64 ^ DAT_000489b0._4_4_,local_68 ^ (uint)DAT_000489b0);
  local_40 = CONCAT44(uStack_5c ^ DAT_000489b8._4_4_,uStack_60 ^ (uint)DAT_000489b8);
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
  uVar15 = local_2c & 0x7fffffff;
  if (uVar15 < 0x7fff0000 ||
      0x7fff0000 - uVar15 < (uint)(-local_30 < (uint)(-local_34 < (uint)(local_38 == 0)))) {
    if ((local_38 != 0 || local_30 != 0) || (local_34 != 0 || uVar15 != 0x7fff0000)) {
      puVar16 = &local_30;
      uVar15 = local_2c & 0x80000000;
      local_30 = 0;
      local_c8 = 0;
      local_c4 = 0;
      goto LAB_00048958;
    }
    local_c8 = 0;
    local_c4 = 0;
    puVar24 = (uint *)(DAT_000489ec + 0x48940);
  }
  else {
    puVar16 = (uint *)&local_40;
    uVar15 = local_2c | 0x8000;
    puVar24 = (uint *)&local_48;
    local_c8 = local_38;
    local_c4 = local_34;
LAB_00048958:
    *puVar16 = local_30;
    puVar16[1] = uVar15;
  }
  local_c0 = puVar24[2];
  local_bc = puVar24[3];
  local_1b8 = a_15.lo._4_4_;
LAB_00048184:
  puVar11[2] = local_1b8;
  puVar11[6] = local_c0;
  puVar11[3] = local_1c8;
  puVar11[4] = local_c8;
  puVar11[5] = local_c4;
  puVar11[7] = local_bc;
  *puVar11 = local_1b0;
  puVar11[1] = local_1b4;
  return;
}

