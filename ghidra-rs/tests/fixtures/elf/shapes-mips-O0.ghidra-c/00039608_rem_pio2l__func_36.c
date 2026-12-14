
i32 rem_pio2l__func_36(f80 x,f80 (*y) [2])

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
  compiler_rt_f80__struct_2_Abi b_07;
  compiler_rt_f80__struct_2_Abi b_08;
  compiler_rt_f80__struct_2_Abi b_09;
  compiler_rt_f80__struct_2_Abi b_10;
  compiler_rt_f80__struct_2_Abi b_11;
  ushort uVar3;
  int iVar4;
  double *pdVar5;
  i32 iVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  uint *puVar10;
  uint uVar11;
  uint *puVar12;
  uint uVar13;
  uint uVar14;
  ushort uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  double dVar22;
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
  undefined4 in_stack_fffffd28;
  undefined4 uVar23;
  undefined4 in_stack_fffffd2c;
  undefined4 uVar24;
  undefined2 in_stack_fffffd30;
  undefined2 uVar25;
  uint local_2a0;
  ushort local_298;
  uint local_294;
  uint local_288;
  uint local_284;
  uint local_280 [25];
  uint local_21c;
  uint local_218;
  uint local_214;
  uint local_210;
  undefined4 local_20c;
  undefined2 local_208;
  uint local_200;
  uint local_1fc;
  undefined4 local_1f8;
  undefined4 local_1f4;
  uint local_1f0;
  undefined4 local_1ec;
  ushort local_1e8;
  uint local_1e0;
  uint local_1dc;
  undefined4 local_1d8;
  undefined4 local_1d4;
  uint local_1d0;
  undefined4 local_1cc;
  ushort local_1c8;
  uint local_1c0;
  uint local_1bc;
  undefined4 local_1b8;
  undefined4 local_1b4;
  uint local_1b0;
  undefined4 local_1ac;
  ushort local_1a8;
  uint local_1a0;
  uint local_19c;
  undefined4 local_198;
  undefined4 local_194;
  undefined1 local_190 [8];
  ushort local_188;
  uint local_180;
  uint local_17c;
  undefined4 local_178;
  undefined4 local_174;
  uint local_170;
  undefined4 local_16c;
  ushort local_168;
  uint local_160;
  uint local_15c;
  undefined4 local_158;
  undefined4 local_154;
  undefined1 local_150 [8];
  ushort local_148;
  uint local_140;
  uint local_13c;
  undefined4 local_138;
  undefined4 local_134;
  uint local_130;
  undefined4 local_12c;
  ushort local_128;
  uint local_120;
  uint local_11c;
  undefined4 local_118;
  undefined4 local_114;
  uint local_110;
  undefined4 local_10c;
  undefined2 local_108;
  uint local_100;
  uint local_fc;
  undefined4 local_f8;
  undefined4 local_f4;
  uint local_f0;
  undefined4 local_ec;
  ushort local_e8;
  uint local_e0;
  uint local_dc;
  undefined4 local_d8;
  undefined4 local_d4;
  uint local_d0;
  undefined4 local_cc;
  undefined2 local_c8;
  uint local_c0;
  uint local_bc;
  undefined2 local_b8;
  uint local_b0;
  undefined4 local_ac;
  ushort local_a8;
  double local_a0;
  double local_98;
  undefined8 local_90;
  double local_88;
  double local_80;
  uint local_78;
  uint local_74;
  undefined4 local_70;
  undefined4 local_6c;
  uint local_68;
  uint local_64;
  ushort local_60;
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
                    /* Unresolved local var: f64[3] tx@[DW_OP_breg29(sp): +584]
                       Unresolved local var: f64[2] ty@[DW_OP_breg29(sp): +608]
                       Unresolved local var: u16 x_se@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 r@[???] */
  puVar12 = (uint *)((unkuint10)x >> 0x20);
  puVar10 = SUB104(x,0);
  local_bc = puVar10[1];
  local_50 = (ushort)puVar10[2];
                    /* Unresolved local var: u32 rhs@[???]
                       Unresolved local var: u16 top@[???]
                       Unresolved local var: u32 lhs@[???]
                       Unresolved local var: u80 bits@[???]
                       Unresolved local var: u16 bit_width@[???] */
  uVar11 = local_bc >> 0x10;
  uVar18 = local_50 & 0x7fff;
  if (0x4018c90e < (uVar18 << 0x10 | uVar11)) {
    local_c0 = *puVar10;
    uVar7 = (uint)(short)local_50;
    if (uVar18 == 0x7fff) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = local_50 ^ 0x8000;
      local_58 = local_c0;
      local_54 = local_bc;
      local_48 = local_c0;
      local_44 = local_bc;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(in_stack_fffffd30,CONCAT44(in_stack_fffffd2c,in_stack_fffffd28)));
      *(ushort *)(puVar12 + 2) = local_30;
      puVar12[1] = local_34;
      *puVar12 = local_38;
      puVar12[4] = local_38;
      puVar12[5] = local_34;
      puVar12[7] = puVar12[3];
      puVar12[6] = puVar12[2];
      return 0;
    }
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???] */
    uVar13 = uVar7 & 0x7fff;
    local_b8 = (undefined2)uVar18;
    uVar19 = uVar18;
    if (uVar13 == 0x7fff) {
      bVar2 = 0x80000000 < local_bc;
      if (local_bc == 0x80000000) {
        bVar2 = local_c0 != 0;
      }
      iVar4 = 0xffff;
      if (bVar2) {
        iVar4 = 0;
      }
    }
    else if (uVar13 == 0) {
      if (local_c0 == 0 && local_bc == 0) {
        iVar4 = 0;
      }
      else {
        uVar19 = (local_c0 | local_bc) >> 0x10;
        iVar8 = LZCOUNT(local_c0 >> 0x10 | local_bc << 0x10) + 0x20;
        if (uVar11 != 0) {
          iVar8 = LZCOUNT(uVar11);
        }
        iVar4 = 0x40;
        if (local_c0 << 0x10 != 0) {
          iVar4 = LZCOUNT(local_c0 << 0x10);
        }
        iVar4 = iVar4 + 0x40;
        if (uVar19 != 0 || (local_bc & 0xffff) != 0) {
          iVar4 = iVar8;
        }
        iVar4 = -0x3fee - iVar4;
      }
    }
    else {
      iVar4 = uVar13 - 0x3fff;
    }
    ldexp__func_42((f80)CONCAT28((short)(0x17 - iVar4),CONCAT44(&local_c0,&local_b0)),uVar19);
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 result@[???] */
    uVar11 = 0;
    if (0x3ffe < (local_a8 & 0x7fff)) {
      if ((local_a8 & 0x7fff) < 0x401e) {
        local_280[0x10] = local_b0;
        local_280[0x11] = local_ac;
        local_280[0x17] = 0;
        local_280[0x16] = 0;
        local_280[0x15] = 0;
        local_280[0x14] = 0;
        local_280[0x13] = 0;
        local_280[0x12] = 0;
        uVar11 = 0x3e - (int)(short)local_a8;
        uVar19 = uVar11 >> 3 & 0xc;
        uVar19 = *(uint *)((int)local_280 + uVar19 + 0x40) >> (uVar11 & 0x1f) |
                 (*(int *)((int)local_280 + uVar19 + 0x44) << 1) << (uVar11 & 0x1f ^ 0x1f);
        uVar11 = -uVar19;
        if (-1 < (short)local_a8) {
          uVar11 = uVar19;
        }
      }
      else {
        uVar11 = (int)(short)local_a8 >> 0xf ^ 0x7fffffff;
      }
    }
    local_a0 = (double)(int)uVar11;
    uVar9 = (uint)((ulonglong)local_a0 >> 0x20);
    uVar13 = SUB84(local_a0,0);
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???]
                       Unresolved local var: u16 sign@[???] */
    uVar19 = uVar9 & 0x7fffffff;
    if (uVar19 - 0x100000 >> 0x15 < 0x3ff) {
      local_48 = (uint)((longlong)local_a0 << 0xb);
      local_44 = (uint)((ulonglong)((longlong)local_a0 << 0xb) >> 0x20) | 0x80000000;
      uVar15 = (ushort)(uVar19 >> 0x14) + 0x3c00;
    }
    else if (uVar19 >> 0x14 < 0x7ff) {
      if (uVar13 == 0 && ((ulonglong)local_a0 & 0x7fffffff00000000) == 0) {
        local_48 = 0;
        local_44 = 0;
        uVar15 = 0;
      }
      else {
                    /* Unresolved local var: u16 scale@[???] */
        iVar4 = LZCOUNT(uVar13) + 0x20;
        if (((ulonglong)local_a0 & 0x7fffffff00000000) != 0) {
          iVar4 = LZCOUNT(uVar19);
        }
        uVar14 = iVar4 + 0x75U & 0x7f;
        uVar21 = uVar14 + 0xb;
        uVar16 = 0x34 - uVar14;
        uVar17 = uVar13 << (uVar21 & 0x1f);
        local_48 = uVar17;
        local_44 = uVar19 << (uVar21 & 0x1f) | (uVar13 >> 1) >> ((uVar21 ^ 0x1f) & 0x1f);
        if ((uVar21 & 0x20) != 0) {
          local_48 = 0;
          local_44 = uVar17;
        }
        local_44 = local_44 | 0x80000000;
        uVar15 = (ushort)((uVar9 << 1) << ((uVar16 & 0xffff ^ 0x1f) & 0x1f)) |
                 (ushort)(uVar13 >> (uVar16 & 0x1f));
        if ((uVar16 & 0x20) != 0) {
          uVar15 = (ushort)(uVar19 >> (uVar16 & 0x1f));
        }
        uVar15 = uVar15 ^ 1 | 0x3c01U - (short)uVar14;
      }
    }
    else {
      local_48 = (uint)((longlong)local_a0 << 0xb);
      local_44 = (uint)((ulonglong)((longlong)local_a0 << 0xb) >> 0x20) | 0x80000000;
      uVar15 = 0x7fff;
    }
    local_58 = local_b0;
    local_50 = local_a8;
    uVar3 = 0x8000;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_54 = local_ac;
    if (-1 < (int)uVar11) {
      uVar3 = 0;
    }
    local_40 = (uVar15 | uVar3) ^ 0x8000;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(in_stack_fffffd30,CONCAT44(in_stack_fffffd2c,in_stack_fffffd28)));
    local_74 = local_34;
    local_78 = local_38;
    local_70 = CONCAT22(local_70._2_2_,local_30);
    uVar25 = 0;
    a_10._12_4_ = local_34;
    a_10._8_4_ = local_38;
    b_10.mantissa._4_4_ = local_6c;
    b_10.mantissa._0_4_ = local_70;
    b_10._8_4_ = 0;
    b_10._12_4_ = 0x80000000;
    a_10.mantissa = ZEXT48(&local_68);
    uVar23 = local_70;
    uVar24 = local_6c;
    __mulxf3(a_10,b_10);
    uVar11 = 0;
    if (0x3ffe < (local_60 & 0x7fff)) {
      if ((local_60 & 0x7fff) < 0x401e) {
        local_280[8] = local_68;
        local_280[9] = local_64;
        local_280[0xf] = 0;
        local_280[0xe] = 0;
        local_280[0xd] = 0;
        local_280[0xc] = 0;
        local_280[0xb] = 0;
        local_280[10] = 0;
        uVar11 = 0x3e - (int)(short)local_60;
        uVar19 = uVar11 >> 3 & 0xc;
        uVar19 = *(uint *)((int)local_280 + uVar19 + 0x20) >> (uVar11 & 0x1f) |
                 (*(int *)((int)local_280 + uVar19 + 0x24) << 1) << (uVar11 & 0x1f ^ 0x1f);
        uVar11 = -uVar19;
        if (-1 < (short)local_60) {
          uVar11 = uVar19;
        }
      }
      else {
        uVar11 = (int)(short)local_60 >> 0xf ^ 0x7fffffff;
      }
    }
    local_98 = (double)(int)uVar11;
    uVar9 = (uint)((ulonglong)local_98 >> 0x20);
    uVar13 = SUB84(local_98,0);
    uVar19 = uVar9 & 0x7fffffff;
    if (uVar19 - 0x100000 >> 0x15 < 0x3ff) {
      local_48 = (uint)((longlong)local_98 << 0xb);
      local_44 = (uint)((ulonglong)((longlong)local_98 << 0xb) >> 0x20) | 0x80000000;
      uVar15 = (ushort)(uVar19 >> 0x14) + 0x3c00;
    }
    else if (uVar19 >> 0x14 < 0x7ff) {
      if (uVar13 == 0 && ((ulonglong)local_98 & 0x7fffffff00000000) == 0) {
        local_48 = 0;
        local_44 = 0;
        uVar15 = 0;
      }
      else {
        iVar4 = LZCOUNT(uVar13) + 0x20;
        if (((ulonglong)local_98 & 0x7fffffff00000000) != 0) {
          iVar4 = LZCOUNT(uVar19);
        }
        uVar14 = iVar4 + 0x75U & 0x7f;
        uVar21 = uVar14 + 0xb;
        uVar16 = 0x34 - uVar14;
        uVar17 = uVar13 << (uVar21 & 0x1f);
        local_48 = uVar17;
        local_44 = uVar19 << (uVar21 & 0x1f) | (uVar13 >> 1) >> ((uVar21 ^ 0x1f) & 0x1f);
        if ((uVar21 & 0x20) != 0) {
          local_48 = 0;
          local_44 = uVar17;
        }
        local_44 = local_44 | 0x80000000;
        uVar15 = (ushort)((uVar9 << 1) << ((uVar16 & 0xffff ^ 0x1f) & 0x1f)) |
                 (ushort)(uVar13 >> (uVar16 & 0x1f));
        if ((uVar16 & 0x20) != 0) {
          uVar15 = (ushort)(uVar19 >> (uVar16 & 0x1f));
        }
        uVar15 = uVar15 ^ 1 | 0x3c01U - (short)uVar14;
      }
    }
    else {
      local_48 = (uint)((longlong)local_98 << 0xb);
      local_44 = (uint)((ulonglong)((longlong)local_98 << 0xb) >> 0x20) | 0x80000000;
      uVar15 = 0x7fff;
    }
    local_58 = local_68;
    local_50 = local_60;
    uVar3 = 0x8000;
    local_54 = local_64;
    if (-1 < (int)uVar11) {
      uVar3 = 0;
    }
    local_40 = (uVar15 | uVar3) ^ 0x8000;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(uVar24,uVar23)));
    local_78 = local_38;
    local_74 = local_34;
    local_70 = CONCAT22(local_70._2_2_,local_30);
    a_11._12_4_ = local_34;
    a_11._8_4_ = local_38;
    b_11.mantissa._4_4_ = local_6c;
    b_11.mantissa._0_4_ = local_70;
    b_11._8_4_ = 0;
    b_11._12_4_ = 0x80000000;
    a_11.mantissa = ZEXT48(&local_68);
    __mulxf3(a_11,b_11);
    uVar19 = (uint)local_60;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 abs_result@[???]
                       Unresolved local var: u64 result@[???] */
    uVar13 = uVar19 & 0x7fff;
    uVar11 = local_64 & 0x7fffffff;
    if ((uVar13 - 0x3c01 & 0xffff) < (uVar13 - 0x43ff & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
      local_90._0_4_ = local_68 >> 0xb | local_64 << 0x15;
      uVar9 = uVar11 >> 0xb | uVar19 << 0x14;
      if ((local_68 & 0x7ff) < 0x401) {
        uVar9 = uVar9 + 0x40000000;
        if ((local_68 & 0x7ff) == 0x400) {
          uVar11 = (uint)local_90 + (local_68 >> 0xb & 1);
          uVar9 = uVar9 + (uVar11 < (uint)local_90);
          local_90._0_4_ = uVar11;
        }
      }
      else {
        uVar9 = uVar9 + ((uint)local_90 + 1 == 0) + 0x40000000;
        local_90._0_4_ = (uint)local_90 + 1;
      }
    }
    else if ((uVar13 == 0x7fff) && (local_68 != 0 || uVar11 != 0)) {
      uVar9 = local_64 >> 0xb | 0x7ff80000;
      local_90._0_4_ = local_68 >> 0xb | local_64 << 0x15;
    }
    else if (uVar13 < 0x43ff) {
                    /* Unresolved local var: u16 shift@[???] */
      local_90._0_4_ = 0;
      uVar9 = 0;
      if (0x3bc0 < uVar13) {
        uVar13 = -uVar19;
                    /* Unresolved local var: u64 round_bits@[???]
                       Unresolved local var: u1 sticky@[???] */
        uVar9 = uVar11 >> (uVar13 & 0x1f);
        uVar17 = uVar13 & 0x20;
        uVar21 = local_68 << (uVar13 & 0x1f);
        uVar16 = uVar13 & 0x3f ^ 0x1f;
        uVar14 = uVar9;
        if (uVar17 != 0) {
          uVar14 = 0;
        }
        uVar20 = (local_64 << 1) << (uVar16 & 0x1f) | local_68 >> (uVar13 & 0x1f);
        if (uVar17 != 0) {
          uVar20 = uVar9;
        }
        uVar9 = uVar14 >> 0xb;
        uVar11 = uVar11 << (uVar13 & 0x1f) | (local_68 >> 1) >> (uVar16 & 0x1f);
        if (uVar17 != 0) {
          uVar11 = uVar21;
        }
        local_90._0_4_ = uVar20 >> 0xb | uVar14 << 0x15;
        if (uVar17 != 0) {
          uVar21 = 0;
        }
        uVar11 = uVar20 & 0x7ff | (uint)(uVar21 != 0 || uVar11 != 0);
        if (uVar11 < 0x401) {
          if (uVar11 == 0x400) {
            uVar11 = uVar20 >> 0xb & 1;
            local_90._0_4_ = uVar11 + (uint)local_90;
            uVar9 = uVar9 + ((uint)local_90 < uVar11);
          }
        }
        else {
          local_90._0_4_ = (uint)local_90 + 1;
          uVar9 = uVar9 + ((uint)local_90 == 0);
        }
      }
    }
    else {
      uVar9 = 0x7ff00000;
      local_90._0_4_ = 0;
    }
    local_90._4_4_ = uVar9 | (uVar19 & 0x8000) << 0x10;
    pdVar5 = (double *)&local_90;
    do {
      dVar22 = *pdVar5;
      pdVar5 = pdVar5 + -1;
    } while (dVar22 == 0.0);
    iVar6 = rem_pio2_large((i32)&local_a0,(i32)&local_88,uVar18 - 0x4016);
    dVar22 = local_80 + local_88;
    uVar9 = (uint)((ulonglong)dVar22 >> 0x20);
    uVar13 = SUB84(dVar22,0);
    uVar11 = uVar9 & 0x7fffffff;
    local_80 = local_80 - (dVar22 - local_88);
    uVar18 = SUB84(local_80,0);
    uVar19 = (uint)((ulonglong)local_80 >> 0x20);
    uVar15 = (ushort)(uVar11 >> 0x10);
    if ((int)uVar7 < 0) {
                    /* Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 a_abs@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???] */
      if (uVar11 - 0x100000 >> 0x15 < 0x3ff) {
        uVar7 = (uint)((ulonglong)((longlong)dVar22 << 0xb) >> 0x20) | 0x80000000;
        uVar14 = (uint)((longlong)dVar22 << 0xb);
        uVar15 = (uVar15 >> 4) + 0x3c00;
      }
      else if (uVar11 >> 0x14 < 0x7ff) {
        if (uVar13 == 0 && ((ulonglong)dVar22 & 0x7fffffff00000000) == 0) {
          uVar14 = 0;
          uVar7 = 0;
          uVar15 = 0;
        }
        else {
                    /* Unresolved local var: u16 scale@[???] */
          iVar4 = LZCOUNT(uVar13) + 0x20;
          if (((ulonglong)dVar22 & 0x7fffffff00000000) != 0) {
            iVar4 = LZCOUNT(uVar11);
          }
          uVar17 = iVar4 + 0x75U & 0x7f;
          uVar16 = uVar17 + 0xb;
          uVar20 = 0x34 - uVar17;
          uVar21 = uVar13 << (uVar16 & 0x1f);
          uVar14 = uVar21;
          uVar7 = uVar11 << (uVar16 & 0x1f) | (uVar13 >> 1) >> ((uVar16 ^ 0x1f) & 0x1f);
          if ((uVar16 & 0x20) != 0) {
            uVar14 = 0;
            uVar7 = uVar21;
          }
          uVar7 = uVar7 | 0x80000000;
          uVar15 = (ushort)((uVar9 << 1) << ((uVar20 & 0xffff ^ 0x1f) & 0x1f)) |
                   (ushort)(uVar13 >> (uVar20 & 0x1f));
          if ((uVar20 & 0x20) != 0) {
            uVar15 = (ushort)(uVar11 >> (uVar20 & 0x1f));
          }
          uVar15 = uVar15 ^ 1 | 0x3c01U - (short)uVar17;
        }
      }
      else {
        uVar14 = (uint)((longlong)dVar22 << 0xb);
        uVar7 = (uint)((ulonglong)((longlong)dVar22 << 0xb) >> 0x20) | 0x80000000;
        uVar15 = 0x7fff;
      }
      uVar3 = 0x8000;
      if (-1 < (longlong)dVar22) {
        uVar3 = 0;
      }
                    /* Unresolved local var: u64 a_abs@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u16 sign@[???] */
      *puVar12 = uVar14;
      puVar12[1] = uVar7;
      *(ushort *)(puVar12 + 2) = (uVar15 | uVar3) ^ 0x8000;
      uVar11 = uVar19 & 0x7fffffff;
      if (uVar11 - 0x100000 >> 0x15 < 0x3ff) {
        uVar7 = (uint)((ulonglong)((longlong)local_80 << 0xb) >> 0x20) | 0x80000000;
        uVar13 = (uint)((longlong)local_80 << 0xb);
        uVar15 = (ushort)(uVar11 >> 0x14) + 0x3c00;
      }
      else if (uVar11 >> 0x14 < 0x7ff) {
        if (uVar18 == 0 && ((ulonglong)local_80 & 0x7fffffff00000000) == 0) {
          uVar13 = 0;
          uVar7 = 0;
          uVar15 = 0;
        }
        else {
                    /* Unresolved local var: u16 scale@[???] */
          iVar4 = LZCOUNT(uVar18) + 0x20;
          if (((ulonglong)local_80 & 0x7fffffff00000000) != 0) {
            iVar4 = LZCOUNT(uVar11);
          }
          uVar9 = iVar4 + 0x75U & 0x7f;
          uVar17 = uVar9 + 0xb;
          uVar21 = 0x34 - uVar9;
          uVar14 = uVar18 << (uVar17 & 0x1f);
          uVar13 = uVar14;
          uVar7 = uVar11 << (uVar17 & 0x1f) | (uVar18 >> 1) >> ((uVar17 ^ 0x1f) & 0x1f);
          if ((uVar17 & 0x20) != 0) {
            uVar13 = 0;
            uVar7 = uVar14;
          }
          uVar7 = uVar7 | 0x80000000;
          uVar15 = (ushort)((uVar19 << 1) << ((uVar21 & 0xffff ^ 0x1f) & 0x1f)) |
                   (ushort)(uVar18 >> (uVar21 & 0x1f));
          if ((uVar21 & 0x20) != 0) {
            uVar15 = (ushort)(uVar11 >> (uVar21 & 0x1f));
          }
          uVar15 = uVar15 ^ 1 | 0x3c01U - (short)uVar9;
        }
      }
      else {
        uVar13 = (uint)((longlong)local_80 << 0xb);
        uVar7 = (uint)((ulonglong)((longlong)local_80 << 0xb) >> 0x20) | 0x80000000;
        uVar15 = 0x7fff;
      }
      uVar3 = 0x8000;
      puVar12[4] = uVar13;
      puVar12[5] = uVar7;
      if (-1 < (longlong)local_80) {
        uVar3 = 0;
      }
      *(ushort *)(puVar12 + 6) = (uVar15 | uVar3) ^ 0x8000;
      return -iVar6;
    }
                    /* Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 a_abs@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???] */
    if (uVar11 - 0x100000 >> 0x15 < 0x3ff) {
      uVar7 = (uint)((ulonglong)((longlong)dVar22 << 0xb) >> 0x20) | 0x80000000;
      uVar14 = (uint)((longlong)dVar22 << 0xb);
      uVar15 = (uVar15 >> 4) + 0x3c00;
    }
    else if (uVar11 >> 0x14 < 0x7ff) {
      if (uVar13 == 0 && ((ulonglong)dVar22 & 0x7fffffff00000000) == 0) {
        uVar14 = 0;
        uVar7 = 0;
        uVar15 = 0;
      }
      else {
                    /* Unresolved local var: u16 scale@[???] */
        iVar4 = LZCOUNT(uVar13) + 0x20;
        if (((ulonglong)dVar22 & 0x7fffffff00000000) != 0) {
          iVar4 = LZCOUNT(uVar11);
        }
        uVar17 = iVar4 + 0x75U & 0x7f;
        uVar16 = uVar17 + 0xb;
        uVar20 = 0x34 - uVar17;
        uVar21 = uVar13 << (uVar16 & 0x1f);
        uVar14 = uVar21;
        uVar7 = uVar11 << (uVar16 & 0x1f) | (uVar13 >> 1) >> ((uVar16 ^ 0x1f) & 0x1f);
        if ((uVar16 & 0x20) != 0) {
          uVar14 = 0;
          uVar7 = uVar21;
        }
        uVar7 = uVar7 | 0x80000000;
        uVar15 = (ushort)((uVar9 << 1) << ((uVar20 & 0xffff ^ 0x1f) & 0x1f)) |
                 (ushort)(uVar13 >> (uVar20 & 0x1f));
        if ((uVar20 & 0x20) != 0) {
          uVar15 = (ushort)(uVar11 >> (uVar20 & 0x1f));
        }
        uVar15 = uVar15 ^ 1 | 0x3c01U - (short)uVar17;
      }
    }
    else {
      uVar14 = (uint)((longlong)dVar22 << 0xb);
      uVar7 = (uint)((ulonglong)((longlong)dVar22 << 0xb) >> 0x20) | 0x80000000;
      uVar15 = 0x7fff;
    }
    uVar3 = 0x8000;
    if (-1 < (longlong)dVar22) {
      uVar3 = 0;
    }
                    /* Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 a_abs@[???]
                       Unresolved local var: u16 sign@[???] */
    *puVar12 = uVar14;
    puVar12[1] = uVar7;
    *(ushort *)(puVar12 + 2) = uVar15 | uVar3;
    uVar11 = uVar19 & 0x7fffffff;
    if (uVar11 - 0x100000 >> 0x15 < 0x3ff) {
      uVar7 = (uint)((ulonglong)((longlong)local_80 << 0xb) >> 0x20) | 0x80000000;
      uVar13 = (uint)((longlong)local_80 << 0xb);
      uVar15 = (ushort)(uVar11 >> 0x14) + 0x3c00;
    }
    else if (uVar11 >> 0x14 < 0x7ff) {
      if (uVar18 == 0 && ((ulonglong)local_80 & 0x7fffffff00000000) == 0) {
        uVar13 = 0;
        uVar7 = 0;
        uVar15 = 0;
      }
      else {
                    /* Unresolved local var: u16 scale@[???] */
        iVar4 = LZCOUNT(uVar18) + 0x20;
        if (((ulonglong)local_80 & 0x7fffffff00000000) != 0) {
          iVar4 = LZCOUNT(uVar11);
        }
        uVar9 = iVar4 + 0x75U & 0x7f;
        uVar17 = uVar9 + 0xb;
        uVar21 = 0x34 - uVar9;
        uVar14 = uVar18 << (uVar17 & 0x1f);
        uVar13 = uVar14;
        uVar7 = uVar11 << (uVar17 & 0x1f) | (uVar18 >> 1) >> ((uVar17 ^ 0x1f) & 0x1f);
        if ((uVar17 & 0x20) != 0) {
          uVar13 = 0;
          uVar7 = uVar14;
        }
        uVar7 = uVar7 | 0x80000000;
        uVar15 = (ushort)((uVar19 << 1) << ((uVar21 & 0xffff ^ 0x1f) & 0x1f)) |
                 (ushort)(uVar18 >> (uVar21 & 0x1f));
        if ((uVar21 & 0x20) != 0) {
          uVar15 = (ushort)(uVar11 >> (uVar21 & 0x1f));
        }
        uVar15 = uVar15 ^ 1 | 0x3c01U - (short)uVar9;
      }
    }
    else {
      uVar13 = (uint)((longlong)local_80 << 0xb);
      uVar7 = (uint)((ulonglong)((longlong)local_80 << 0xb) >> 0x20) | 0x80000000;
      uVar15 = 0x7fff;
    }
    uVar3 = 0x8000;
    puVar12[4] = uVar13;
    puVar12[5] = uVar7;
    if (-1 < (longlong)local_80) {
      uVar3 = 0;
    }
    *(ushort *)(puVar12 + 6) = uVar15 | uVar3;
    return iVar6;
  }
                    /* Unresolved local var: f80 fn_@[???]
                       Unresolved local var: f80 r@[???]
                       Unresolved local var: f80 w@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ey@[???] */
  local_214 = puVar10[3];
  local_218 = puVar10[2];
  local_21c = puVar10[1];
  local_280[0x18] = *puVar10;
  uVar7 = puVar10[3];
  uVar25 = 0x152a;
  uVar11 = puVar10[2];
  a.mantissa._0_4_ = &local_210;
  b.exponent = 0x152a;
  b.mantissa = *(undefined8 *)(puVar10 + 2);
  b._10_2_ = 0x4e44;
  b._12_4_ = 0xa2f9836e;
  a.mantissa._4_4_ = 0x3ffe;
  a._8_8_ = *(undefined8 *)puVar10;
  __mulxf3(a,b);
  local_44 = 0xc0000000;
  local_40 = 0x403e;
  local_48 = 0;
  local_54 = local_20c;
  local_58 = local_210;
  local_50 = local_208;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(uVar7,uVar11)));
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  local_44 = 0xc0000000;
  local_40 = 0xc03e;
  local_48 = 0;
  local_54 = local_34;
  local_58 = local_38;
  local_50 = local_30;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(uVar7,uVar11)));
  uVar15 = local_30;
  local_2a0 = local_34;
  local_294 = local_38;
                    /* Unresolved local var: i32 q@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 result@[???] */
  local_298 = local_30;
  local_288 = 0;
  if (0x3ffe < (local_30 & 0x7fff)) {
    if ((local_30 & 0x7fff) < 0x401e) {
      local_280[0] = local_38;
      local_280[1] = local_34;
      local_280[7] = 0;
      local_280[6] = 0;
      local_280[5] = 0;
      local_280[4] = 0;
      local_280[3] = 0;
      local_280[2] = 0;
      uVar11 = 0x3e - (int)(short)local_30;
      uVar7 = uVar11 >> 3 & 0xc;
      uVar11 = *(uint *)((int)local_280 + uVar7) >> (uVar11 & 0x1f) |
               (*(int *)((int)local_280 + uVar7 + 4) << 1) << (uVar11 & 0x1f ^ 0x1f);
      local_288 = -uVar11;
      if (-1 < (short)local_30) {
        local_288 = uVar11;
      }
    }
    else {
      local_288 = (int)(short)local_30 >> 0xf ^ 0x7fffffff;
    }
  }
  local_200 = local_38;
  local_1f8 = CONCAT22(local_1f8._2_2_,local_30);
  local_1fc = local_34;
  uVar25 = 0;
  a_00.mantissa._0_4_ = &local_1f0;
  a_00._12_4_ = local_34;
  a_00._8_4_ = local_38;
  b_00.mantissa._4_4_ = local_1f4;
  b_00.mantissa._0_4_ = local_1f8;
  b_00.exponent = 0;
  b_00._10_2_ = 0x2200;
  b_00._12_4_ = 0xc90fdaa2;
  a_00.mantissa._4_4_ = local_1f4;
  uVar23 = local_1f8;
  __mulxf3(a_00,b_00);
  local_50 = (ushort)puVar10[2];
  local_58 = *puVar10;
  local_54 = puVar10[1];
  local_40 = local_1e8 ^ 0x8000;
  local_44 = local_1ec;
  local_48 = local_1f0;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(local_1f4,uVar23)));
  uVar3 = local_30;
  uVar11 = local_34;
  local_284 = local_38;
  local_1dc = local_2a0;
  local_1e0 = local_294;
  local_1d8 = CONCAT22(local_1d8._2_2_,uVar15);
  uVar25 = 0x747f;
  a_01._12_4_ = local_2a0;
  a_01._8_4_ = local_294;
  b_01.mantissa._4_4_ = local_1d4;
  b_01.mantissa._0_4_ = local_1d8;
  b_01.exponent = 0x747f;
  b_01._10_2_ = 0x399d;
  b_01._12_4_ = 0x973dcb3b;
  a_01.mantissa = ZEXT48(&local_1d0);
  uVar23 = local_1d8;
  __mulxf3(a_01,b_01);
  local_54 = uVar11;
  local_58 = local_284;
  local_50 = uVar3;
  local_44 = local_1cc;
  local_48 = local_1d0;
  local_40 = local_1c8 ^ 0x8000;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(local_1d4,uVar23)));
  local_288 = local_288 & 0x7fffffff;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if (((((local_30 & 0x7fff) != 0x7fff) || (local_38 == 0 && local_34 == 0x80000000)) &&
      ((short)local_30 < 0)) &&
     ((local_38 != 0x2168c235 || local_34 != 0xc90fdaa2) || local_30 != 0xbffe)) {
                    /* Unresolved local var: u80 b_fraction@[???] */
    bVar2 = 0xc90fdaa2 < local_34;
    if (local_34 == 0xc90fdaa2) {
      bVar2 = 0x2168c234 < local_38;
    }
    bVar1 = 0xbffe < local_30;
    if (local_30 == 0xbffe) {
      bVar1 = bVar2;
    }
    if (bVar1) {
      local_58 = local_294;
      local_54 = local_2a0;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_44 = 0x80000000;
      local_40 = 0xbfff;
      local_48 = 0;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_1d4,uVar23)));
      uVar15 = local_30;
      local_2a0 = local_34;
      local_294 = local_38;
      local_298 = local_30;
      local_1bc = local_34;
      local_1c0 = local_38;
      local_1b8 = CONCAT22(local_1b8._2_2_,local_30);
      uVar25 = 0;
      a_02._12_4_ = local_34;
      a_02._8_4_ = local_38;
      b_02.mantissa._4_4_ = local_1b4;
      b_02.mantissa._0_4_ = local_1b8;
      b_02.exponent = 0;
      b_02._10_2_ = 0x2200;
      b_02._12_4_ = 0xc90fdaa2;
      a_02.mantissa = ZEXT48(&local_1b0);
      uVar23 = local_1b8;
      __mulxf3(a_02,b_02);
      local_50 = (ushort)puVar10[2];
      local_58 = *puVar10;
      local_54 = puVar10[1];
      local_40 = local_1a8 ^ 0x8000;
      local_44 = local_1ac;
      local_48 = local_1b0;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_1b4,uVar23)));
      local_19c = local_2a0;
      local_1a0 = local_294;
      local_198 = CONCAT22(local_198._2_2_,uVar15);
      local_284 = local_38;
      uVar25 = 0x747f;
      a_03._12_4_ = local_2a0;
      a_03._8_4_ = local_294;
      b_03.mantissa._4_4_ = local_194;
      b_03.mantissa._0_4_ = local_198;
      b_03.exponent = 0x747f;
      b_03._10_2_ = 0x399d;
      b_03._12_4_ = 0x973dcb3b;
      a_03.mantissa = ZEXT48(local_190);
      uVar23 = local_198;
      __mulxf3(a_03,b_03);
      local_288 = local_288 - 1;
      local_1c8 = local_188;
      goto LAB_00039fa8;
    }
  }
  local_44 = local_1cc;
  local_48 = local_1d0;
  local_58 = local_284;
  local_50 = uVar3;
  local_54 = uVar11;
  local_40 = local_1c8 ^ 0x8000;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(local_1d4,uVar23)));
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  local_194 = local_1d4;
  if ((((local_30 & 0x7fff) != 0x7fff) || (!(local_38 != 0 || local_34 != 0x80000000))) &&
     ((-1 < (short)local_30 &&
      (!((local_38 == 0x2168c235 && local_34 == 0xc90fdaa2) && local_30 == 0x3ffe))))) {
                    /* Unresolved local var: u80 b_fraction@[???] */
    bVar2 = local_34 < 0xc90fdaa2;
    if (local_34 == 0xc90fdaa2) {
      bVar2 = local_38 < 0x2168c235;
    }
    bVar1 = local_30 < 0x3ffe;
    if (local_30 == 0x3ffe) {
      bVar1 = bVar2;
    }
    if (!bVar1) {
      local_44 = 0x80000000;
      local_40 = 0x3fff;
      local_48 = 0;
      local_54 = local_2a0;
      local_58 = local_294;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_1d4,uVar23)));
      uVar15 = local_30;
      local_2a0 = local_34;
      local_294 = local_38;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
      local_298 = local_30;
      local_17c = local_34;
      local_180 = local_38;
      local_178 = CONCAT22(local_178._2_2_,local_30);
      uVar25 = 0;
      a_04._12_4_ = local_34;
      a_04._8_4_ = local_38;
      b_04.mantissa._4_4_ = local_174;
      b_04.mantissa._0_4_ = local_178;
      b_04.exponent = 0;
      b_04._10_2_ = 0x2200;
      b_04._12_4_ = 0xc90fdaa2;
      a_04.mantissa = ZEXT48(&local_170);
      uVar23 = local_178;
      __mulxf3(a_04,b_04);
      local_50 = (ushort)puVar10[2];
      local_58 = *puVar10;
      local_54 = puVar10[1];
      local_40 = local_168 ^ 0x8000;
      local_44 = local_16c;
      local_48 = local_170;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_174,uVar23)));
      local_15c = local_2a0;
      local_160 = local_294;
      local_158 = CONCAT22(local_158._2_2_,uVar15);
      local_284 = local_38;
      uVar25 = 0x747f;
      a_05._12_4_ = local_2a0;
      a_05._8_4_ = local_294;
      b_05.mantissa._4_4_ = local_154;
      b_05.mantissa._0_4_ = local_158;
      b_05.exponent = 0x747f;
      b_05._10_2_ = 0x399d;
      b_05._12_4_ = 0x973dcb3b;
      a_05.mantissa = ZEXT48(local_150);
      uVar23 = local_158;
      __mulxf3(a_05,b_05);
      local_288 = local_288 + 1;
      local_1c8 = local_148;
      local_194 = local_154;
    }
  }
LAB_00039fa8:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_58 = local_284;
  uVar15 = local_1c8 ^ 0x8000;
  local_40 = uVar15;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(local_194,uVar23)));
  puVar12[1] = local_34;
  *puVar12 = local_38;
  *(ushort *)(puVar12 + 2) = local_30;
  if (0x16 < (int)(uVar18 - (local_30 & 0x7fff))) {
                    /* Unresolved local var: f80 t@[???]
                       Unresolved local var: i32 ey2@[???] */
    local_140 = local_294;
    local_138 = CONCAT22(local_138._2_2_,local_298);
    local_13c = local_2a0;
    uVar25 = 0;
    a_06.mantissa._0_4_ = &local_130;
    a_06._12_4_ = local_2a0;
    a_06._8_4_ = local_294;
    b_06.mantissa._4_4_ = local_134;
    b_06.mantissa._0_4_ = local_138;
    b_06.exponent = 0;
    b_06._10_2_ = 0x3a00;
    b_06._12_4_ = 0x973dcb3b;
    a_06.mantissa._4_4_ = local_134;
    uVar23 = local_138;
    __mulxf3(a_06,b_06);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = local_130;
    local_58 = local_284;
    local_44 = local_12c;
    local_40 = local_128 ^ 0x8000;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_134,uVar23)));
    uVar3 = local_30;
    uVar7 = local_34;
    uVar11 = local_38;
    local_11c = local_2a0;
    local_120 = local_294;
    local_118 = CONCAT22(local_118._2_2_,local_298);
    a_07.mantissa._0_4_ = &local_110;
    uVar25 = 0x5205;
    a_07._12_4_ = local_2a0;
    a_07._8_4_ = local_294;
    b_07.mantissa._4_4_ = local_114;
    b_07.mantissa._0_4_ = local_118;
    b_07.exponent = 0x5205;
    b_07._10_2_ = 0x39a2;
    b_07._12_4_ = 0xc51701b8;
    a_07.mantissa._4_4_ = 0x3fae;
    uVar23 = local_118;
    __mulxf3(a_07,b_07);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = uVar3 ^ 0x8000;
    local_58 = local_284;
    local_44 = uVar7;
    local_48 = uVar11;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_114,uVar23)));
    local_54 = local_34;
    local_58 = local_38;
    local_50 = local_30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_12c;
    local_48 = local_130;
    local_40 = local_128 ^ 0x8000;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_114,uVar23)));
    local_54 = local_10c;
    local_58 = local_110;
    local_50 = local_108;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = local_30 ^ 0x8000;
    local_44 = local_34;
    local_48 = local_38;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_114,uVar23)));
    local_54 = uVar7;
    local_58 = uVar11;
    local_50 = uVar3;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = local_34;
    uVar15 = local_30 ^ 0x8000;
    local_48 = local_38;
    local_40 = uVar15;
    add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
            (f80)CONCAT28(uVar25,CONCAT44(local_114,uVar23)));
    puVar12[1] = local_34;
    *puVar12 = local_38;
    *(ushort *)(puVar12 + 2) = local_30;
    if ((int)(uVar18 - (local_30 & 0x7fff)) < 0x3e) {
      local_284 = uVar11;
      local_194 = local_114;
    }
    else {
      local_100 = local_294;
      local_f8 = CONCAT22(local_f8._2_2_,local_298);
      local_fc = local_2a0;
      uVar25 = 0;
      a_08.mantissa._0_4_ = &local_f0;
      a_08._12_4_ = local_2a0;
      a_08._8_4_ = local_294;
      b_08.mantissa._4_4_ = local_f4;
      b_08.mantissa._0_4_ = local_f8;
      b_08.exponent = 0;
      b_08._10_2_ = 0x3a00;
      b_08._12_4_ = 0xc51701b8;
      a_08.mantissa._4_4_ = local_f4;
      uVar23 = local_f8;
      __mulxf3(a_08,b_08);
      local_54 = uVar7;
      local_58 = uVar11;
      local_50 = uVar3;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_44 = local_ec;
      local_48 = local_f0;
      local_40 = local_e8 ^ 0x8000;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_f4,uVar23)));
      uVar15 = local_30;
      uVar18 = local_34;
      local_284 = local_38;
      local_dc = local_2a0;
      a_09.mantissa._0_4_ = &local_d0;
      local_e0 = local_294;
      local_d8 = CONCAT22(local_d8._2_2_,local_298);
      uVar25 = 0x60ce;
      a_09._12_4_ = local_2a0;
      a_09._8_4_ = local_294;
      b_09.mantissa._4_4_ = local_d4;
      b_09.mantissa._0_4_ = local_d8;
      b_09.exponent = 0x60ce;
      b_09._10_2_ = 0xddd6;
      b_09._12_4_ = 0xbb5bf6c7;
      a_09.mantissa._4_4_ = 0xbf85;
      uVar23 = local_d8;
      __mulxf3(a_09,b_09);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = uVar15 ^ 0x8000;
      local_54 = uVar7;
      local_58 = uVar11;
      local_44 = uVar18;
      local_48 = local_284;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_d4,uVar23)));
      local_54 = local_34;
      local_58 = local_38;
      local_50 = local_30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_44 = local_ec;
      local_48 = local_f0;
      local_40 = local_e8 ^ 0x8000;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_d4,uVar23)));
      local_58 = local_d0;
      local_54 = local_cc;
      local_50 = local_c8;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_40 = local_30 ^ 0x8000;
      local_44 = local_34;
      local_48 = local_38;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_d4,uVar23)));
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_54 = uVar18;
      local_58 = local_284;
      local_50 = uVar15;
      uVar15 = local_30 ^ 0x8000;
      local_44 = local_34;
      local_48 = local_38;
      local_40 = uVar15;
      add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
              (f80)CONCAT28(uVar25,CONCAT44(local_d4,uVar23)));
      puVar12[1] = local_34;
      *puVar12 = local_38;
      *(ushort *)(puVar12 + 2) = local_30;
      local_194 = local_d4;
    }
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  local_58 = local_284;
  local_40 = local_30 ^ 0x8000;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(local_194,uVar23)));
  local_54 = local_34;
  local_58 = local_38;
  local_50 = local_30;
  local_40 = uVar15;
  add_f80((f80)CONCAT28((short)&local_48,CONCAT44(&local_58,&local_38)),
          (f80)CONCAT28(uVar25,CONCAT44(local_194,uVar23)));
  puVar12[5] = local_34;
  puVar12[4] = local_38;
  *(ushort *)(puVar12 + 6) = local_30;
  return local_288;
}

