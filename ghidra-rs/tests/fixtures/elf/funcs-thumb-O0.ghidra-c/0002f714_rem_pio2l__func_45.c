
i32 rem_pio2l__func_45(f80 x,f80 (*y) [2])

{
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
  undefined1 auVar1 [12];
  compiler_rt_f80__struct_2_Abi b_12;
  undefined8 uVar2;
  undefined8 uVar3;
  ushort uVar4;
  double *pdVar5;
  i32 iVar6;
  uint *in_r1;
  uint uVar7;
  ushort uVar8;
  uint uVar9;
  uint uVar10;
  uint *puVar11;
  ushort *puVar12;
  uint uVar13;
  uint uVar14;
  ushort uVar15;
  uint *puVar16;
  uint uVar17;
  undefined4 *puVar18;
  uint uVar19;
  int iVar20;
  uint *puVar21;
  bool bVar22;
  uint in_fpscr;
  undefined4 extraout_s0;
  undefined4 extraout_s0_00;
  undefined4 extraout_s0_01;
  undefined4 extraout_s0_02;
  undefined4 extraout_s0_03;
  undefined4 extraout_s0_04;
  undefined4 extraout_s0_05;
  undefined4 extraout_s0_06;
  undefined4 extraout_s0_07;
  undefined4 extraout_s0_08;
  undefined4 extraout_s0_09;
  undefined4 extraout_s0_10;
  undefined4 extraout_s0_11;
  undefined4 extraout_s0_12;
  undefined4 extraout_s0_13;
  undefined4 extraout_s0_14;
  undefined4 extraout_s0_15;
  undefined4 extraout_s0_16;
  undefined4 extraout_s0_17;
  undefined4 extraout_s0_18;
  undefined4 uVar23;
  undefined4 extraout_s0_19;
  undefined6 uVar24;
  f80 in_q1;
  double dVar25;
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
  uint local_22c;
  ushort *local_228;
  uint local_220;
  uint local_21c;
  uint local_218;
  uint local_214;
  ushort *local_208;
  uint *local_204;
  uint local_200 [9];
  uint local_1dc;
  undefined4 local_1d8;
  undefined4 local_1d4;
  undefined4 local_1d0;
  undefined4 local_1cc;
  undefined4 local_1c8;
  undefined4 local_1c4;
  undefined4 local_1c0;
  undefined4 local_1bc;
  undefined4 local_1b8;
  undefined4 local_1b4;
  undefined4 local_1b0;
  undefined4 local_1ac;
  undefined4 local_1a8;
  undefined4 local_1a4;
  uint local_1a0;
  undefined4 local_19c;
  undefined2 local_198;
  undefined4 local_190;
  undefined4 local_18c;
  ushort local_188;
  uint local_180;
  uint local_17c;
  ushort local_178;
  uint auStack_170 [2];
  uint auStack_168 [2];
  undefined4 auStack_160 [4];
  uint auStack_150 [2];
  ushort auStack_148 [4];
  uint auStack_140 [2];
  ushort auStack_138 [4];
  uint local_130 [2];
  uint local_128 [2];
  undefined4 local_120 [4];
  uint local_110 [2];
  ushort local_108 [4];
  uint local_100 [2];
  ushort local_f8 [4];
  undefined4 local_f0;
  undefined4 local_ec;
  ushort local_e8;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined2 local_d8;
  undefined4 local_d0;
  undefined4 local_cc;
  ushort local_c8;
  undefined4 local_c0;
  undefined4 local_bc;
  undefined2 local_b8;
  undefined4 local_b0;
  uint local_ac;
  undefined2 local_a8;
  undefined4 local_a0;
  undefined4 local_9c;
  uint local_98;
  ulonglong uStack_90;
  ulonglong uStack_88;
  undefined8 local_80;
  double dStack_78;
  double dStack_70;
  uint local_68;
  uint local_64;
  uint local_60;
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
                    /* Unresolved local var: f64[3] tx@[???]
                       Unresolved local var: f64[2] ty@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: f64 r@[???] */
  uVar24 = (undefined6)((unkuint10)x >> 0x20);
  puVar12 = (ushort *)((int)*y + 8);
  uVar8 = *puVar12;
  a.mantissa._4_4_ = *(uint *)((int)*y + 4);
  local_b0 = *(undefined4 *)*y;
  uVar17 = uVar8 & 0x7fff;
  if (0x4018c90e < (uVar17 << 0x10 | a.mantissa._4_4_ >> 0x10)) {
    if (uVar17 == 0x7fff) {
      local_50 = *puVar12;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = local_50 ^ 0x8000;
      local_58 = local_b0;
      local_54 = a.mantissa._4_4_;
      local_48 = local_b0;
      local_44 = a.mantissa._4_4_;
      add_f80(x,in_q1);
      *in_r1 = local_38;
      in_r1[1] = local_34;
      *(ushort *)(in_r1 + 2) = local_30;
      *(undefined8 *)(in_r1 + 4) = *(undefined8 *)in_r1;
      *(undefined8 *)(in_r1 + 6) = *(undefined8 *)(in_r1 + 2);
      return 0;
    }
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???] */
    local_a8 = (undefined2)uVar17;
    local_ac = a.mantissa._4_4_;
    ldexp__func_51(x,(i32)&local_a0);
    a_06.mantissa._4_4_ = 0;
    local_50 = (ushort)local_98;
    uVar9 = (uint)(short)local_50;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 result@[???] */
    if (0x3ffe < (local_98 & 0x7fff)) {
      if ((local_98 & 0x7fff) < 0x401e) {
        local_1c0 = local_a0;
        local_1a4 = 0;
        local_1a8 = 0;
        local_1ac = 0;
        local_1b0 = 0;
        local_1b4 = 0;
        local_1b8 = 0;
        local_1bc = local_9c;
        uVar7 = (0x3e - uVar9 & 0x7f) >> 5;
        a_06.mantissa._4_4_ = 0x3e - uVar9 & 0x1f;
        a_06.mantissa._4_4_ =
             local_200[uVar7 + 0x10] >> a_06.mantissa._4_4_ |
             (local_200[uVar7 + 0x11] << 1) << (a_06.mantissa._4_4_ ^ 0x1f);
        if (0x7fffffff < uVar9) {
          a_06.mantissa._4_4_ = -a_06.mantissa._4_4_;
        }
      }
      else {
        a_06.mantissa._4_4_ = (int)uVar9 >> 0xf ^ 0x7fffffff;
      }
    }
    uStack_90 = VectorSignedToFloat(a_06.mantissa._4_4_,(byte)(in_fpscr >> 0x16) & 3);
    uVar9 = (uint)(uStack_90 >> 0x20);
    uVar14 = (uint)uStack_90;
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a_abs@[???] */
    uVar7 = uVar9 & 0x7fffffff;
    if (uVar7 - 0x100000 < 0x7fe00000) {
      local_40 = (ushort)(uVar7 >> 0x14) + 0x3c00;
      local_44 = uVar9 << 0xb | uVar14 >> 0x15 | 0x80000000;
      local_48 = uVar14 << 0xb;
    }
    else if (uVar7 < 0x7ff00000) {
      if (uVar14 == 0 && (uStack_90 & 0x7fffffff00000000) == 0) {
        local_48 = 0;
        local_44 = 0;
        local_40 = 0;
      }
      else {
                    /* Unresolved local var: u16 scale@[???] */
        iVar20 = LZCOUNT(uVar14) + 0x20;
        if ((uStack_90 & 0x7fffffff00000000) != 0) {
          iVar20 = LZCOUNT(uVar7);
        }
        uVar9 = iVar20 + 0x75U & 0x7f;
        local_48 = uVar14 << uVar9 + 0xb;
        local_44 = uVar14 >> (0x15 - uVar9 & 0xff) | uVar7 << uVar9 + 0xb;
        uVar19 = 0x34 - uVar9;
        if (-1 < (int)(uVar9 - 0x15)) {
          local_48 = 0;
          local_44 = uVar14 << (uVar9 - 0x15 & 0xff);
        }
        local_44 = local_44 | 0x80000000;
        uVar15 = (ushort)(uVar14 >> (uVar19 & 0xff)) |
                 (ushort)(uVar7 << (0x20 - (uVar19 & 0xffff) & 0xff));
        uVar14 = (uVar19 & 0xffff) - 0x20;
        if (-1 < (int)uVar14) {
          uVar15 = (ushort)(uVar7 >> (uVar14 & 0xff));
        }
        local_40 = uVar15 ^ 1 | 0x3c01U - (short)uVar9;
      }
    }
    else {
      local_48 = uVar14 << 0xb;
      local_40 = 0x7fff;
      local_44 = uVar9 << 0xb | uVar14 >> 0x15 | 0x80000000;
    }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    if (0x7fffffff < a_06.mantissa._4_4_) {
      local_40 = local_40 | 0x8000;
    }
    local_40 = local_40 ^ 0x8000;
    local_58 = local_a0;
    local_54 = local_9c;
    add_f80((f80)CONCAT64(uVar24,a_06.mantissa._4_4_),in_q1);
    a_06.mantissa._4_4_ = 0;
    a_11._12_4_ = local_34;
    a_11._8_4_ = local_38;
    a_11.mantissa._0_4_ = &local_68;
    auVar1 = ZEXT212(local_30);
    b_11._12_4_ = 0x80000000;
    b_11.mantissa = auVar1._0_8_;
    b_11.exponent = auVar1._8_2_;
    b_11._10_2_ = auVar1._10_2_;
    a_11.mantissa._4_4_ = 0x4017;
    __mulxf3(a_11,b_11);
    local_50 = (ushort)local_60;
    uVar9 = (uint)(short)local_50;
    if (0x3ffe < (local_60 & 0x7fff)) {
      if ((local_60 & 0x7fff) < 0x401e) {
        local_200[8] = local_68;
        local_1c4 = 0;
        local_1c8 = 0;
        local_1cc = 0;
        local_1d0 = 0;
        local_1d4 = 0;
        local_1d8 = 0;
        local_1dc = local_64;
        uVar7 = (0x3e - uVar9 & 0x7f) >> 5;
        a_06.mantissa._4_4_ = 0x3e - uVar9 & 0x1f;
        a_06.mantissa._4_4_ =
             local_200[uVar7 + 8] >> a_06.mantissa._4_4_ |
             (local_200[uVar7 + 9] << 1) << (a_06.mantissa._4_4_ ^ 0x1f);
        if (0x7fffffff < uVar9) {
          a_06.mantissa._4_4_ = -a_06.mantissa._4_4_;
        }
      }
      else {
        a_06.mantissa._4_4_ = (int)uVar9 >> 0xf ^ 0x7fffffff;
      }
    }
    uStack_88 = VectorSignedToFloat(a_06.mantissa._4_4_,(byte)(in_fpscr >> 0x16) & 3);
    uVar9 = (uint)(uStack_88 >> 0x20);
    uVar14 = (uint)uStack_88;
    uVar7 = uVar9 & 0x7fffffff;
    if (uVar7 - 0x100000 < 0x7fe00000) {
      local_40 = (ushort)(uVar7 >> 0x14) + 0x3c00;
      local_48 = uVar14 << 0xb;
      local_44 = uVar9 << 0xb | uVar14 >> 0x15 | 0x80000000;
    }
    else if (uVar7 < 0x7ff00000) {
      if (uVar14 == 0 && (uStack_88 & 0x7fffffff00000000) == 0) {
        local_48 = 0;
        local_44 = 0;
        local_40 = 0;
      }
      else {
        iVar20 = LZCOUNT(uVar14) + 0x20;
        if ((uStack_88 & 0x7fffffff00000000) != 0) {
          iVar20 = LZCOUNT(uVar7);
        }
        uVar9 = iVar20 + 0x75U & 0x7f;
        local_48 = uVar14 << uVar9 + 0xb;
        local_44 = uVar14 >> (0x15 - uVar9 & 0xff) | uVar7 << uVar9 + 0xb;
        uVar19 = 0x34 - uVar9;
        if (-1 < (int)(uVar9 - 0x15)) {
          local_44 = uVar14 << (uVar9 - 0x15 & 0xff);
          local_48 = 0;
        }
        local_44 = local_44 | 0x80000000;
        uVar15 = (ushort)(uVar14 >> (uVar19 & 0xff)) |
                 (ushort)(uVar7 << (0x20 - (uVar19 & 0xffff) & 0xff));
        uVar14 = (uVar19 & 0xffff) - 0x20;
        if (-1 < (int)uVar14) {
          uVar15 = (ushort)(uVar7 >> (uVar14 & 0xff));
        }
        local_40 = uVar15 ^ 1 | 0x3c01U - (short)uVar9;
      }
    }
    else {
      local_48 = uVar14 << 0xb;
      local_40 = 0x7fff;
      local_44 = uVar9 << 0xb | uVar14 >> 0x15 | 0x80000000;
    }
    if (0x7fffffff < a_06.mantissa._4_4_) {
      local_40 = local_40 | 0x8000;
    }
    local_40 = local_40 ^ 0x8000;
    local_58 = local_68;
    local_54 = local_64;
    add_f80((f80)CONCAT64(uVar24,a_06.mantissa._4_4_),in_q1);
    auVar1 = ZEXT212(local_30);
    b_12._12_4_ = 0x80000000;
    b_12.mantissa = auVar1._0_8_;
    b_12.exponent = auVar1._8_2_;
    b_12._10_2_ = auVar1._10_2_;
    a_12._12_4_ = local_34;
    a_12._8_4_ = local_38;
    a_12.mantissa = ZEXT48(&local_68);
    __mulxf3(a_12,b_12);
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: u64 abs_result@[???]
                       Unresolved local var: u64 result@[???] */
    uVar9 = local_64 & 0x7fffffff;
    a_06.mantissa._4_4_ = local_60 & 0x7fff;
    pdVar5 = (double *)&local_80;
    if ((a_06.mantissa._4_4_ - 0x3c01 & 0xffff) < (a_06.mantissa._4_4_ - 0x43ff & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
      local_80._0_4_ = local_68 >> 0xb | local_64 << 0x15;
      uVar7 = uVar9 >> 0xb | local_60 << 0x14;
      if (0x400 < (local_68 & 0x7ff)) {
        bVar22 = 0xfffffffe < (uint)local_80;
        local_80._0_4_ = (uint)local_80 + 1;
        uVar7 = uVar7 + 0x40000000 + (uint)bVar22;
        goto LAB_000308cc;
      }
      uVar7 = uVar7 + 0x40000000;
      if ((local_68 & 0x7ff) != 0x400) goto LAB_000308cc;
      a_06.mantissa._4_4_ = local_68 >> 0xb & 1;
      bVar22 = CARRY4((uint)local_80,a_06.mantissa._4_4_);
      local_80._0_4_ = (uint)local_80 + a_06.mantissa._4_4_;
    }
    else {
      if ((a_06.mantissa._4_4_ == 0x7fff) && (local_68 != 0 || uVar9 != 0)) {
        uVar7 = local_64 >> 0xb | 0x7ff80000;
        local_80._0_4_ = local_68 >> 0xb | local_64 << 0x15;
        goto LAB_000308cc;
      }
      if (0x43fe < a_06.mantissa._4_4_) {
        local_80._0_4_ = 0;
        uVar7 = 0x7ff00000;
        goto LAB_000308cc;
      }
                    /* Unresolved local var: u16 shift@[???] */
      local_80._0_4_ = 0;
      uVar7 = 0;
      if (a_06.mantissa._4_4_ < 0x3bc1) goto LAB_000308cc;
                    /* Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
      a_06.mantissa._4_4_ = -local_60 & 0x3f;
      uVar7 = a_06.mantissa._4_4_ - 0x20;
      bVar22 = -1 < (int)uVar7;
      iVar20 = local_68 << a_06.mantissa._4_4_;
      if (bVar22) {
        iVar20 = 0;
      }
      uVar14 = local_68 >> (0x20 - a_06.mantissa._4_4_ & 0xff) | uVar9 << a_06.mantissa._4_4_;
      if (bVar22) {
        uVar14 = local_68 << (uVar7 & 0xff);
      }
      uVar19 = uVar9 >> a_06.mantissa._4_4_;
      a_06.mantissa._4_4_ =
           local_68 >> a_06.mantissa._4_4_ | uVar9 << (0x20 - a_06.mantissa._4_4_ & 0xff);
      if (bVar22) {
        uVar19 = 0;
        a_06.mantissa._4_4_ = uVar9 >> (uVar7 & 0xff);
      }
      uVar7 = uVar19 >> 0xb;
      local_80._0_4_ = a_06.mantissa._4_4_ >> 0xb | uVar19 << 0x15;
      uVar9 = a_06.mantissa._4_4_ & 0x7ff | (uint)(iVar20 != 0 || uVar14 != 0);
      if (uVar9 < 0x401) {
        if (uVar9 != 0x400) goto LAB_000308cc;
        a_06.mantissa._4_4_ = a_06.mantissa._4_4_ >> 0xb & 1;
        bVar22 = CARRY4(a_06.mantissa._4_4_,(uint)local_80);
        local_80._0_4_ = a_06.mantissa._4_4_ + (uint)local_80;
      }
      else {
        bVar22 = 0xfffffffe < (uint)local_80;
        local_80._0_4_ = (uint)local_80 + 1;
      }
    }
    uVar7 = uVar7 + bVar22;
LAB_000308cc:
    local_80._4_4_ = uVar7 | (local_60 & 0x8000) << 0x10;
    do {
      dVar25 = *pdVar5;
      pdVar5 = pdVar5 + -1;
    } while (dVar25 == 0.0);
    iVar6 = rem_pio2_large((i32)&uStack_90,(i32)&dStack_78,uVar17 - 0x4016);
    dVar25 = dStack_70 + dStack_78;
    uVar7 = SUB84(dVar25,0);
    dStack_70 = dStack_70 - (dVar25 - dStack_78);
    a_06.mantissa._4_4_ = (uint)((ulonglong)dVar25 >> 0x20) & 0x7fffffff;
    uVar9 = SUB84(dStack_70,0);
    uVar17 = (uint)((ulonglong)dStack_70 >> 0x20);
    uVar15 = (ushort)(a_06.mantissa._4_4_ >> 0x10);
    if (-1 < (short)uVar8) {
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???] */
      if (a_06.mantissa._4_4_ - 0x100000 < 0x7fe00000) {
        uVar14 = (uint)((longlong)dVar25 << 0xb);
        uVar8 = (uVar15 >> 4) + 0x3c00;
        uVar19 = (uint)((ulonglong)((longlong)dVar25 << 0xb) >> 0x20) | 0x80000000;
      }
      else if (a_06.mantissa._4_4_ < 0x7ff00000) {
        if (uVar7 == 0 && ((ulonglong)dVar25 & 0x7fffffff00000000) == 0) {
          uVar14 = 0;
          uVar19 = 0;
          uVar8 = 0;
        }
        else {
                    /* Unresolved local var: u16 scale@[???] */
          iVar20 = LZCOUNT(uVar7) + 0x20;
          if (((ulonglong)dVar25 & 0x7fffffff00000000) != 0) {
            iVar20 = LZCOUNT(a_06.mantissa._4_4_);
          }
          uVar10 = iVar20 + 0x75U & 0x7f;
          uVar14 = uVar7 << uVar10 + 0xb;
          uVar19 = uVar7 >> (0x15 - uVar10 & 0xff) | a_06.mantissa._4_4_ << uVar10 + 0xb;
          if (-1 < (int)(uVar10 - 0x15)) {
            uVar14 = 0;
            uVar19 = uVar7 << (uVar10 - 0x15 & 0xff);
          }
          uVar13 = 0x34 - uVar10;
          uVar19 = uVar19 | 0x80000000;
          uVar8 = (ushort)(uVar7 >> (uVar13 & 0xff)) |
                  (ushort)(a_06.mantissa._4_4_ << (0x20 - (uVar13 & 0xffff) & 0xff));
          uVar7 = (uVar13 & 0xffff) - 0x20;
          if (-1 < (int)uVar7) {
            uVar8 = (ushort)(a_06.mantissa._4_4_ >> (uVar7 & 0xff));
          }
          uVar8 = uVar8 ^ 1 | 0x3c01U - (short)uVar10;
        }
      }
      else {
        uVar14 = (uint)((longlong)dVar25 << 0xb);
        uVar8 = 0x7fff;
        uVar19 = (uint)((ulonglong)((longlong)dVar25 << 0xb) >> 0x20) | 0x80000000;
      }
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???] */
      if (0x7fffffffffffffff < (ulonglong)dVar25) {
        uVar8 = uVar8 | 0x8000;
      }
      *(ushort *)(in_r1 + 2) = uVar8;
      *in_r1 = uVar14;
      in_r1[1] = uVar19;
      uVar17 = uVar17 & 0x7fffffff;
      if (uVar17 - 0x100000 < 0x7fe00000) {
        uVar8 = (ushort)(uVar17 >> 0x14) + 0x3c00;
        a_06.mantissa._4_4_ = (uint)((longlong)dStack_70 << 0xb);
        uVar7 = (uint)((ulonglong)((longlong)dStack_70 << 0xb) >> 0x20) | 0x80000000;
      }
      else if (uVar17 < 0x7ff00000) {
        if (uVar9 == 0 && ((ulonglong)dStack_70 & 0x7fffffff00000000) == 0) {
          a_06.mantissa._4_4_ = 0;
          uVar7 = 0;
          uVar8 = 0;
        }
        else {
                    /* Unresolved local var: u16 scale@[???] */
          iVar20 = LZCOUNT(uVar9) + 0x20;
          if (((ulonglong)dStack_70 & 0x7fffffff00000000) != 0) {
            iVar20 = LZCOUNT(uVar17);
          }
          uVar14 = iVar20 + 0x75U & 0x7f;
          a_06.mantissa._4_4_ = uVar9 << uVar14 + 0xb;
          uVar7 = uVar9 >> (0x15 - uVar14 & 0xff) | uVar17 << uVar14 + 0xb;
          uVar19 = 0x34 - uVar14;
          if (-1 < (int)(uVar14 - 0x15)) {
            uVar7 = uVar9 << (uVar14 - 0x15 & 0xff);
            a_06.mantissa._4_4_ = 0;
          }
          uVar7 = uVar7 | 0x80000000;
          uVar8 = (ushort)(uVar9 >> (uVar19 & 0xff)) |
                  (ushort)(uVar17 << (0x20 - (uVar19 & 0xffff) & 0xff));
          uVar9 = (uVar19 & 0xffff) - 0x20;
          if (-1 < (int)uVar9) {
            uVar8 = (ushort)(uVar17 >> (uVar9 & 0xff));
          }
          uVar8 = uVar8 ^ 1 | 0x3c01U - (short)uVar14;
        }
      }
      else {
        a_06.mantissa._4_4_ = (uint)((longlong)dStack_70 << 0xb);
        uVar8 = 0x7fff;
        uVar7 = (uint)((ulonglong)((longlong)dStack_70 << 0xb) >> 0x20) | 0x80000000;
      }
      in_r1[4] = a_06.mantissa._4_4_;
      in_r1[5] = uVar7;
      if (0x7fffffffffffffff < (ulonglong)dStack_70) {
        uVar8 = uVar8 | 0x8000;
      }
      *(ushort *)(in_r1 + 6) = uVar8;
      return iVar6;
    }
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???] */
    if (a_06.mantissa._4_4_ - 0x100000 < 0x7fe00000) {
      uVar14 = (uint)((longlong)dVar25 << 0xb);
      uVar8 = (uVar15 >> 4) + 0x3c00;
      uVar19 = (uint)((ulonglong)((longlong)dVar25 << 0xb) >> 0x20) | 0x80000000;
    }
    else if (a_06.mantissa._4_4_ < 0x7ff00000) {
      if (uVar7 == 0 && ((ulonglong)dVar25 & 0x7fffffff00000000) == 0) {
        uVar14 = 0;
        uVar19 = 0;
        uVar8 = 0;
      }
      else {
                    /* Unresolved local var: u16 scale@[???] */
        iVar20 = LZCOUNT(uVar7) + 0x20;
        if (((ulonglong)dVar25 & 0x7fffffff00000000) != 0) {
          iVar20 = LZCOUNT(a_06.mantissa._4_4_);
        }
        uVar10 = iVar20 + 0x75U & 0x7f;
        uVar14 = uVar7 << uVar10 + 0xb;
        uVar19 = uVar7 >> (0x15 - uVar10 & 0xff) | a_06.mantissa._4_4_ << uVar10 + 0xb;
        if (-1 < (int)(uVar10 - 0x15)) {
          uVar14 = 0;
          uVar19 = uVar7 << (uVar10 - 0x15 & 0xff);
        }
        uVar13 = 0x34 - uVar10;
        uVar19 = uVar19 | 0x80000000;
        uVar8 = (ushort)(uVar7 >> (uVar13 & 0xff)) |
                (ushort)(a_06.mantissa._4_4_ << (0x20 - (uVar13 & 0xffff) & 0xff));
        uVar7 = (uVar13 & 0xffff) - 0x20;
        if (-1 < (int)uVar7) {
          uVar8 = (ushort)(a_06.mantissa._4_4_ >> (uVar7 & 0xff));
        }
        uVar8 = uVar8 ^ 1 | 0x3c01U - (short)uVar10;
      }
    }
    else {
      uVar14 = (uint)((longlong)dVar25 << 0xb);
      uVar8 = 0x7fff;
      uVar19 = (uint)((ulonglong)((longlong)dVar25 << 0xb) >> 0x20) | 0x80000000;
    }
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???] */
    if (0x7fffffffffffffff < (ulonglong)dVar25) {
      uVar8 = uVar8 | 0x8000;
    }
    *(ushort *)(in_r1 + 2) = uVar8 ^ 0x8000;
    *in_r1 = uVar14;
    in_r1[1] = uVar19;
    uVar17 = uVar17 & 0x7fffffff;
    if (uVar17 - 0x100000 < 0x7fe00000) {
      a_06.mantissa._4_4_ = (uint)((longlong)dStack_70 << 0xb);
      uVar8 = (ushort)(uVar17 >> 0x14) + 0x3c00;
      uVar7 = (uint)((ulonglong)((longlong)dStack_70 << 0xb) >> 0x20) | 0x80000000;
    }
    else if (uVar17 < 0x7ff00000) {
      if (uVar9 == 0 && ((ulonglong)dStack_70 & 0x7fffffff00000000) == 0) {
        a_06.mantissa._4_4_ = 0;
        uVar7 = 0;
        uVar8 = 0;
      }
      else {
                    /* Unresolved local var: u16 scale@[???] */
        iVar20 = LZCOUNT(uVar9) + 0x20;
        if (((ulonglong)dStack_70 & 0x7fffffff00000000) != 0) {
          iVar20 = LZCOUNT(uVar17);
        }
        uVar19 = iVar20 + 0x75U & 0x7f;
        uVar14 = uVar19 - 0x15;
        a_06.mantissa._4_4_ = uVar9 << uVar19 + 0xb;
        uVar7 = uVar9 >> (0x15 - uVar19 & 0xff) | uVar17 << uVar19 + 0xb;
        uVar10 = 0x34 - uVar19;
        if (-1 < (int)uVar14) {
          uVar7 = uVar9 << (uVar14 & 0xff);
        }
        uVar7 = uVar7 | 0x80000000;
        if (-1 < (int)uVar14) {
          a_06.mantissa._4_4_ = 0;
        }
        uVar8 = (ushort)(uVar9 >> (uVar10 & 0xff)) |
                (ushort)(uVar17 << (0x20 - (uVar10 & 0xffff) & 0xff));
        uVar9 = (uVar10 & 0xffff) - 0x20;
        if (-1 < (int)uVar9) {
          uVar8 = (ushort)(uVar17 >> (uVar9 & 0xff));
        }
        uVar8 = uVar8 ^ 1 | 0x3c01U - (short)uVar19;
      }
    }
    else {
      a_06.mantissa._4_4_ = (uint)((longlong)dStack_70 << 0xb);
      uVar8 = 0x7fff;
      uVar7 = (uint)((ulonglong)((longlong)dStack_70 << 0xb) >> 0x20) | 0x80000000;
    }
    in_r1[4] = a_06.mantissa._4_4_;
    in_r1[5] = uVar7;
    if (0x7fffffffffffffff < (ulonglong)dStack_70) {
      uVar8 = uVar8 | 0x8000;
    }
    *(ushort *)(in_r1 + 6) = uVar8 ^ 0x8000;
    return -iVar6;
  }
                    /* Unresolved local var: f80 fn_@[???]
                       Unresolved local var: f80 r@[???]
                       Unresolved local var: f80 w@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ey@[???] */
  a.mantissa._0_4_ = local_200 + 0x18;
  b._8_4_ = 0x4e44152a;
  b.mantissa = *(undefined8 *)puVar12;
  b._12_4_ = 0xa2f9836e;
  a._8_8_ = *(undefined8 *)*y;
  __mulxf3(a,b);
  local_54 = local_19c;
  local_58 = local_1a0;
  local_50 = local_198;
  local_44 = 0xc0000000;
  local_48 = 0;
  local_40 = 0x403e;
  add_f80((f80)CONCAT64(uVar24,extraout_s0),in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_58 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_54 = local_34;
  local_50 = local_30;
  local_40 = 0xc03e;
  local_44 = 0xc0000000;
  local_48 = 0;
  add_f80((f80)CONCAT64(uVar24,extraout_s0_00),in_q1);
  local_214 = local_34;
  local_218 = local_38;
  local_220 = 0;
  a_01._12_4_ = local_34;
  a_01._8_4_ = local_38;
  a_00._12_4_ = local_34;
  a_00._8_4_ = local_38;
  a_00.mantissa._4_4_ = (uint)(short)local_30;
                    /* Unresolved local var: i32 q@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i32 result@[???] */
  if (0x3ffe < (local_30 & 0x7fff)) {
    if ((local_30 & 0x7fff) < 0x401e) {
      local_200[0] = local_38;
      local_200[1] = local_34;
      local_200[2] = 0;
      local_200[7] = 0;
      local_200[6] = 0;
      local_200[5] = 0;
      local_200[4] = 0;
      local_200[3] = 0;
      a_06.mantissa._4_4_ = (0x3e - a_00.mantissa._4_4_ & 0x7f) >> 5;
      uVar9 = 0x3e - a_00.mantissa._4_4_ & 0x1f;
      local_220 = local_200[a_06.mantissa._4_4_] >> uVar9 |
                  (local_200[a_06.mantissa._4_4_ + 1] << 1) << (uVar9 ^ 0x1f);
      if (0x7fffffff < a_00.mantissa._4_4_) {
        local_220 = -local_220;
      }
    }
    else {
      local_220 = (int)a_00.mantissa._4_4_ >> 0xf ^ 0x7fffffff;
    }
  }
  a_00.mantissa._0_4_ = &local_190;
  local_21c = (uint)local_30;
  b_00._8_4_ = 0x22000000;
  b_00.mantissa = (ulonglong)local_21c;
  b_00._12_4_ = 0xc90fdaa2;
  __mulxf3(a_00,b_00);
  local_58 = *(uint *)*y;
  local_54 = *(undefined4 *)((int)*y + 4);
  local_50 = *puVar12;
  local_40 = local_188 ^ 0x8000;
  local_44 = local_18c;
  local_48 = local_190;
  add_f80((f80)CONCAT64(uVar24,extraout_s0_01),in_q1);
  uVar8 = local_30;
  uVar9 = local_34;
  a_06.mantissa._4_4_ = local_38;
  a_01.mantissa._0_4_ = &local_180;
  b_01._8_4_ = 0x399d747f;
  b_01.mantissa = (ulonglong)local_21c;
  b_01._12_4_ = 0x973dcb3b;
  a_01.mantissa._4_4_ = 0x973dcb3b;
  __mulxf3(a_01,b_01);
  local_54 = uVar9;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_208 = (ushort *)local_17c;
  local_44 = local_17c;
  local_204 = (uint *)local_180;
  local_48 = local_180;
  local_58 = a_06.mantissa._4_4_;
  local_50 = uVar8;
  local_40 = local_178 ^ 0x8000;
  add_f80((f80)CONCAT64(uVar24,extraout_s0_02),in_q1);
  local_220 = local_220 & 0x7fffffff;
                    /* Unresolved local var: math.F80 b_rep@[???] */
  if (((~(int)(short)local_30 & 0x7fffU) == 0) && (local_38 != 0 || local_34 != 0x80000000)) {
LAB_0002faf4:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_17c;
    local_48 = local_180;
    local_58 = a_06.mantissa._4_4_;
    local_50 = uVar8;
    local_54 = uVar9;
    local_40 = local_178 ^ 0x8000;
    add_f80((f80)CONCAT64(uVar24,extraout_s0_03),in_q1);
    uVar7 = (uint)local_30;
                    /* Unresolved local var: math.F80 b_rep@[???] */
    uVar23 = extraout_s0_04;
    if (((~uVar7 & 0x7fff) != 0) || (local_38 == 0 && local_34 == 0x80000000)) {
      if (-1 < (short)local_30) {
                    /* Unresolved local var: u80 b_fraction@[???] */
        if (((local_38 == 0x2168c235 && local_34 == 0xc90fdaa2) && uVar7 == 0x3ffe) ||
           (uVar7 < 0x3fff &&
            (uint)(0xc90fdaa2 < local_34 || local_34 + 0x36f0255e < (uint)(0x2168c234 < local_38))
            <= uVar7 - 0x3ffe)) {
          local_22c = 0;
          goto LAB_0002fe60;
        }
        local_204 = local_100;
        local_228 = local_f8;
        puVar21 = local_110;
        puVar11 = local_130;
        local_208 = local_108;
        puVar18 = local_120;
        a_03._12_4_ = local_214;
        a_03._8_4_ = local_218;
        puVar16 = local_128;
        b_03._4_8_ = 0;
        b_03.mantissa._0_4_ = local_21c;
        b_03._12_4_ = 0x80000000;
        a_03.mantissa._4_4_ = 0x3fff;
        a_03.mantissa._0_4_ = puVar11;
        __addxf3(a_03,b_03);
        local_220 = local_220 + 1;
        goto LAB_0002fd64;
      }
    }
    local_22c = 0;
  }
  else {
    uVar7 = (uint)local_30;
                    /* Unresolved local var: u80 b_fraction@[???] */
    if (((uint)(int)(short)local_30 < 0x80000000) ||
       (((local_38 == 0x2168c235 && local_34 == 0xc90fdaa2) && uVar7 == 0xbffe ||
        (uVar7 < 0xbffe ||
         0xbffe - uVar7 <
         (uint)(local_34 < 0xc90fdaa2 || 0xc90fdaa2 - local_34 < (uint)(local_38 < 0x2168c235))))))
    goto LAB_0002faf4;
    local_204 = auStack_140;
    local_228 = auStack_138;
    puVar21 = auStack_150;
    puVar11 = auStack_170;
    local_208 = auStack_148;
    puVar18 = auStack_160;
    puVar16 = auStack_168;
    a_02._12_4_ = local_214;
    a_02._8_4_ = local_218;
    b_02._4_8_ = 0;
    b_02.mantissa._0_4_ = local_21c;
    b_02._12_4_ = 0x80000000;
    a_02.mantissa._4_4_ = 0x80000000;
    a_02.mantissa._0_4_ = puVar11;
    __subxf3(a_02,b_02);
    local_220 = local_220 - 1;
LAB_0002fd64:
    local_218 = *puVar11;
    local_214 = puVar11[1];
    uVar2 = *(undefined8 *)puVar11;
    local_21c = *puVar16;
    local_22c = puVar16[1];
    uVar3 = *(undefined8 *)puVar16;
    b_04._8_4_ = 0x22000000;
    b_04.mantissa = *(undefined8 *)puVar16;
    b_04._12_4_ = 0xc90fdaa2;
    a_04.mantissa._4_4_ = 0xc90fdaa2;
    a_04.mantissa._0_4_ = puVar18;
    a_04._8_8_ = *(undefined8 *)puVar11;
    __mulxf3(a_04,b_04);
    a_05.mantissa._4_4_ = *(undefined4 *)((int)*y + 0xc);
    b_05._8_4_ = *puVar18;
    b_05.mantissa = *(undefined8 *)puVar12;
    b_05._12_4_ = puVar18[1];
    a_05.mantissa._0_4_ = puVar21;
    a_05._8_8_ = *(undefined8 *)*y;
    __subxf3(a_05,b_05);
    a_06.mantissa._4_4_ = *puVar21;
    uVar9 = puVar21[1];
    uVar8 = *local_208;
    b_06._8_4_ = 0x399d747f;
    b_06.mantissa = uVar3;
    b_06._12_4_ = 0x973dcb3b;
    a_06.mantissa._0_4_ = local_204;
    a_06._8_8_ = uVar2;
    __mulxf3(a_06,b_06);
    local_208 = (ushort *)local_204[1];
    local_178 = *local_228;
    uVar23 = extraout_s0_05;
    local_204 = (uint *)*local_204;
  }
LAB_0002fe60:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_44 = (uint)local_208;
  uVar15 = local_178 ^ 0x8000;
  local_48 = (uint)local_204;
  local_58 = a_06.mantissa._4_4_;
  local_54 = uVar9;
  local_50 = uVar8;
  local_40 = uVar15;
  add_f80((f80)CONCAT64(uVar24,uVar23),in_q1);
  *(ushort *)(in_r1 + 2) = local_30;
  *in_r1 = local_38;
  in_r1[1] = local_34;
  if ((int)(uVar17 - (local_30 & 0x7fff)) < 0x17) {
    uVar23 = extraout_s0_06;
    local_50 = uVar8;
  }
  else {
    a_08._12_4_ = local_214;
    a_08._8_4_ = local_218;
    a_07._12_4_ = local_214;
    a_07._8_4_ = local_218;
                    /* Unresolved local var: f80 t@[???]
                       Unresolved local var: i32 ey2@[???] */
    a_07.mantissa._0_4_ = &local_f0;
    b_07.mantissa._4_4_ = local_22c;
    b_07.mantissa._0_4_ = local_21c;
    b_07._8_4_ = 0x3a000000;
    b_07._12_4_ = 0x973dcb3b;
    a_07.mantissa._4_4_ = 0x973dcb3b;
    __mulxf3(a_07,b_07);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_ec;
    local_48 = local_f0;
    local_58 = a_06.mantissa._4_4_;
    local_54 = uVar9;
    local_50 = uVar8;
    local_40 = local_e8 ^ 0x8000;
    add_f80((f80)CONCAT64(uVar24,extraout_s0_07),in_q1);
    uVar4 = local_30;
    uVar14 = local_34;
    uVar7 = local_38;
    a_08.mantissa._0_4_ = &local_e0;
    b_08.mantissa._4_4_ = local_22c;
    b_08.mantissa._0_4_ = local_21c;
    b_08._8_4_ = 0x39a25205;
    b_08._12_4_ = 0xc51701b8;
    a_08.mantissa._4_4_ = 0x3fae;
    __mulxf3(a_08,b_08);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = uVar4 ^ 0x8000;
    local_44 = uVar14;
    local_48 = uVar7;
    local_58 = a_06.mantissa._4_4_;
    local_54 = uVar9;
    local_50 = uVar8;
    add_f80((f80)CONCAT64(uVar24,extraout_s0_08),in_q1);
    local_58 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_ec;
    local_48 = local_f0;
    local_54 = local_34;
    local_50 = local_30;
    local_40 = local_e8 ^ 0x8000;
    add_f80((f80)CONCAT64(uVar24,extraout_s0_09),in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_38;
    local_40 = local_30 ^ 0x8000;
    local_44 = local_34;
    local_58 = local_e0;
    local_50 = local_d8;
    local_54 = local_dc;
    add_f80((f80)CONCAT64(uVar24,extraout_s0_10),in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    uVar15 = local_30 ^ 0x8000;
    local_208 = (ushort *)local_34;
    local_44 = local_34;
    local_204 = (uint *)local_38;
    local_48 = local_38;
    local_54 = uVar14;
    local_58 = uVar7;
    local_50 = uVar4;
    local_40 = uVar15;
    add_f80((f80)CONCAT64(uVar24,extraout_s0_11),in_q1);
    *(ushort *)(in_r1 + 2) = local_30;
    *in_r1 = local_38;
    in_r1[1] = local_34;
    if ((int)(uVar17 - (local_30 & 0x7fff)) < 0x3e) {
      uVar9 = uVar14;
      a_06.mantissa._4_4_ = uVar7;
      uVar23 = extraout_s0_12;
      local_50 = uVar4;
    }
    else {
      a_09.mantissa._0_4_ = &local_d0;
      b_09.mantissa._4_4_ = local_22c;
      b_09.mantissa._0_4_ = local_21c;
      b_09._8_4_ = 0x3a000000;
      b_09._12_4_ = 0xc51701b8;
      a_09.mantissa._4_4_ = local_34;
      a_09._12_4_ = local_214;
      a_09._8_4_ = local_218;
      __mulxf3(a_09,b_09);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_48 = local_d0;
      local_44 = local_cc;
      local_54 = uVar14;
      local_58 = uVar7;
      local_50 = uVar4;
      local_40 = local_c8 ^ 0x8000;
      add_f80((f80)CONCAT64(uVar24,extraout_s0_13),in_q1);
      uVar8 = local_30;
      uVar9 = local_34;
      a_06.mantissa._4_4_ = local_38;
      a_10.mantissa._0_4_ = &local_c0;
      b_10.mantissa._4_4_ = local_22c;
      b_10.mantissa._0_4_ = local_21c;
      b_10._8_4_ = 0xddd660ce;
      b_10._12_4_ = 0xbb5bf6c7;
      a_10.mantissa._4_4_ = 0xbb5bf6c7;
      a_10._12_4_ = local_214;
      a_10._8_4_ = local_218;
      __mulxf3(a_10,b_10);
      local_58 = uVar7;
      local_50 = uVar4;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = uVar8 ^ 0x8000;
      local_54 = uVar14;
      local_44 = uVar9;
      local_48 = a_06.mantissa._4_4_;
      add_f80((f80)CONCAT64(uVar24,extraout_s0_14),in_q1);
      local_58 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_44 = local_cc;
      local_48 = local_d0;
      local_54 = local_34;
      local_50 = local_30;
      local_40 = local_c8 ^ 0x8000;
      add_f80((f80)CONCAT64(uVar24,extraout_s0_15),in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_48 = local_38;
      local_40 = local_30 ^ 0x8000;
      local_44 = local_34;
      local_54 = local_bc;
      local_58 = local_c0;
      local_50 = local_b8;
      add_f80((f80)CONCAT64(uVar24,extraout_s0_16),in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      uVar15 = local_30 ^ 0x8000;
      local_208 = (ushort *)local_34;
      local_44 = local_34;
      local_204 = (uint *)local_38;
      local_48 = local_38;
      local_54 = uVar9;
      local_58 = a_06.mantissa._4_4_;
      local_50 = uVar8;
      local_40 = uVar15;
      add_f80((f80)CONCAT64(uVar24,extraout_s0_17),in_q1);
      *(ushort *)(in_r1 + 2) = local_30;
      *in_r1 = local_38;
      in_r1[1] = local_34;
      uVar23 = extraout_s0_18;
      local_50 = uVar8;
    }
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_40 = (ushort)in_r1[2] ^ 0x8000;
  local_58 = a_06.mantissa._4_4_;
  local_54 = uVar9;
  add_f80((f80)CONCAT64(uVar24,uVar23),in_q1);
  local_58 = local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_44 = (uint)local_208;
  local_54 = local_34;
  local_50 = local_30;
  local_48 = (uint)local_204;
  local_40 = uVar15;
  add_f80((f80)CONCAT64(uVar24,extraout_s0_19),in_q1);
  in_r1[4] = local_38;
  in_r1[5] = local_34;
  *(ushort *)(in_r1 + 6) = local_30;
  return local_220;
}

