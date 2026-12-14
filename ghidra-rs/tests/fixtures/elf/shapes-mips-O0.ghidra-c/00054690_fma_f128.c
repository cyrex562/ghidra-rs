
void fma_f128(f128 x,f128 y,f128 z)

{
  bool bVar1;
  int iVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  undefined1 b_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  undefined1 b_02 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  undefined1 b_05 [16];
  undefined1 b_06 [16];
  undefined1 b_07 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_08;
  undefined1 b_09 [16];
  undefined1 b_10 [16];
  undefined1 b_11 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_12;
  compiler_rt_f128__struct_0_Abi__struct_1 b_13;
  compiler_rt_f128__struct_0_Abi__struct_1 b_14;
  undefined1 b_15 [16];
  undefined1 b_16 [16];
  undefined1 b_17 [16];
  undefined1 b_18 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_19;
  undefined1 b_20 [16];
  undefined1 b_21 [16];
  undefined1 b_22 [16];
  undefined1 b_23 [16];
  undefined1 b_24 [16];
  undefined1 b_25 [16];
  undefined1 b_26 [16];
  undefined4 uVar3;
  uint uVar4;
  undefined4 uVar5;
  int *piVar6;
  i32 iVar7;
  uint uVar8;
  uint uVar9;
  uint *puVar10;
  uint uVar11;
  int iVar12;
  uint *puVar13;
  uint uVar14;
  int iVar15;
  uint *puVar16;
  uint uVar17;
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
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  undefined1 a_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  undefined1 a_02 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  undefined1 x_00 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  undefined1 a_05 [16];
  undefined1 a_06 [16];
  undefined1 a_07 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_08;
  undefined1 a_09 [16];
  undefined1 a_10 [16];
  undefined1 a_11 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_12;
  compiler_rt_f128__struct_0_Abi__struct_1 a_13;
  compiler_rt_f128__struct_0_Abi__struct_1 a_14;
  undefined1 a_15 [16];
  undefined1 a_16 [16];
  undefined1 a_17 [16];
  undefined1 a_18 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_19;
  undefined1 a_20 [16];
  undefined1 a_21 [16];
  undefined1 a_22 [16];
  undefined1 x_01 [16];
  undefined1 a_23 [16];
  undefined1 a_24 [16];
  undefined1 a_25 [16];
  undefined1 x_02 [16];
  undefined1 a_26 [16];
  i32 in_stack_fffffcb0;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint local_308;
  undefined4 local_304;
  uint local_2fc;
  undefined4 local_2ec;
  uint local_2b8 [23];
  undefined4 local_25c;
  uint local_258;
  undefined4 local_254;
  undefined4 local_250;
  undefined4 local_24c;
  uint local_248;
  uint local_244;
  uint local_240;
  uint local_23c;
  uint local_238;
  uint local_234;
  uint local_230;
  uint local_22c;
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
  uint local_1fc;
  uint local_1f8;
  uint local_1f4;
  uint local_1f0;
  uint local_1ec;
  uint local_1e8;
  undefined4 local_1e4;
  undefined4 local_1e0;
  uint local_1dc;
  uint local_1d8;
  uint local_1d4;
  int local_1d0;
  uint local_1cc;
  undefined1 auStack_1c8 [16];
  uint local_1b8;
  uint local_1b4;
  uint local_1b0;
  uint local_1ac;
  uint local_1a8;
  undefined4 local_1a4;
  undefined4 local_1a0;
  undefined4 local_19c;
  uint local_198;
  uint local_194;
  uint local_190;
  uint local_18c;
  uint local_188;
  undefined4 local_184;
  undefined4 local_180;
  undefined4 local_17c;
  uint local_178;
  uint local_174;
  uint local_170;
  uint local_16c;
  uint local_168;
  uint local_164;
  uint local_160;
  uint local_15c;
  uint local_158;
  uint local_154;
  int local_150;
  uint local_14c;
  uint local_148;
  uint local_144;
  uint local_140;
  uint local_13c;
  uint local_138;
  undefined4 local_134;
  undefined4 local_130;
  uint local_12c;
  uint local_128;
  undefined4 local_124;
  undefined4 local_120;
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
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  uint local_e8;
  uint local_e4;
  uint local_e0;
  uint local_dc;
  uint local_d8;
  uint local_d4;
  uint local_d0;
  uint local_cc;
  uint local_c8;
  undefined4 local_c4;
  undefined4 local_c0;
  undefined4 local_bc;
  uint local_b8;
  uint local_b4;
  uint local_b0;
  uint local_ac;
  uint local_a8;
  uint local_a4;
  uint local_a0;
  uint local_9c;
  uint local_98;
  undefined4 local_94;
  undefined4 local_90;
  undefined4 local_8c;
  uint local_88;
  uint local_84;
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
  
                    /* Unresolved local var: f128 xs@[DW_OP_breg29(sp): +296]
                       Unresolved local var: f128 ys@[DW_OP_breg29(sp): +312]
                       Unresolved local var: compiler_rt.fma.dd128 r@[DW_OP_breg29(sp): +392]
                       Unresolved local var: f128 adj@[DW_OP_breg29(sp): +472]
                       Unresolved local var: math.frexp.Frexp(f128) x1@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x2@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x3@[???]
                       Unresolved local var: i32 ez@[???]
                       Unresolved local var: f128 zs@[???]
                       Unresolved local var: i32 spread@[???]
                       Unresolved local var: compiler_rt.fma.dd128 xy@[???] */
  puVar16 = SUB164((undefined1  [16])x >> 0x60,0);
  puVar13 = SUB164((undefined1  [16])x >> 0x40,0);
  a.lo._4_4_ = SUB164((undefined1  [16])x >> 0x20,0);
  puVar10 = SUB164(x,0);
  uVar24 = *(uint *)((int)a.lo._4_4_ + 0xc);
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
  if (((~uVar24 & 0x7fff0000) == 0) || (uVar23 = puVar13[3], (~uVar23 & 0x7fff0000) == 0)) {
    uVar24 = *(uint *)((int)a.lo._4_4_ + 0xc);
    uVar4 = *puVar13;
    uVar8 = puVar13[1];
    uVar23 = (uint)a.lo._4_4_[1];
    a.lo._0_4_ = local_2b8 + 0x14;
    b.hi._0_4_ = uVar4;
    b.lo = a.lo._4_4_[1];
    b.hi._4_4_ = uVar8;
    a.hi = *a.lo._4_4_;
    __multf3(a,b);
    local_48 = *puVar16;
    local_44 = puVar16[1];
    local_40 = puVar16[2];
    a_00._12_4_ = puVar16[3];
    a_00._4_4_ = &local_58;
    a_00._8_4_ = &local_48;
    a_00._0_4_ = &local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_4c = local_25c;
    local_50 = local_2b8[0x16];
    local_54 = local_2b8[0x15];
    local_58 = local_2b8[0x14];
    b_00._4_4_ = uVar24;
    b_00._0_4_ = uVar23;
    b_00._8_4_ = uVar4;
    b_00._12_4_ = uVar8;
    local_3c = a_00._12_4_;
    add_f128((f128)a_00,(f128)b_00);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    puVar10[3] = local_2c;
    puVar10[2] = local_30;
    puVar10[1] = local_34;
    *puVar10 = local_38;
  }
  else {
    uVar4 = puVar16[3];
                    /* Unresolved local var: u128 remove_sign@[???] */
    if ((~uVar4 & 0x7fff0000) == 0) {
      puVar10[3] = puVar16[3];
      puVar10[2] = puVar16[2];
      puVar10[1] = puVar16[1];
      *puVar10 = *puVar16;
    }
    else {
      uVar28 = *(uint *)((int)a.lo._4_4_ + 4);
      uVar25 = (uint)*a.lo._4_4_;
      uVar20 = (uint)a.lo._4_4_[1];
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
      uVar8 = uVar24 & 0x7fffffff;
      uVar26 = uVar28;
      if (uVar28 == 0) {
        uVar26 = uVar25;
      }
      bVar1 = 0x7fff0000 < uVar8;
      if ((uVar8 ^ 0x7fff0000) == 0) {
        bVar1 = uVar20 != 0;
      }
      if (uVar20 == 0 && (uVar8 ^ 0x7fff0000) == 0) {
        bVar1 = uVar26 != 0;
      }
      if (bVar1) {
        piVar6 = &__anon_973094272;
      }
      else if ((uVar25 == 0 && uVar20 == 0) && (uVar28 == 0 && uVar8 == 0)) {
        piVar6 = &__anon_973094274;
      }
      else {
        piVar6 = &__anon_973094277;
        if ((int)uVar24 < 0) {
          piVar6 = &__anon_973094276;
        }
      }
      uVar26 = puVar13[2];
      uVar8 = puVar16[2];
      if (((piVar6[1] & 1U) == 0) || (*piVar6 != 0)) {
        uVar22 = puVar13[1];
        uVar27 = *puVar13;
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
        uVar18 = uVar23 & 0x7fffffff;
        uVar14 = uVar22;
        if (uVar22 == 0) {
          uVar14 = uVar27;
        }
        bVar1 = 0x7fff0000 < uVar18;
        if ((uVar18 ^ 0x7fff0000) == 0) {
          bVar1 = uVar26 != 0;
        }
        if (uVar26 == 0 && (uVar18 ^ 0x7fff0000) == 0) {
          bVar1 = uVar14 != 0;
        }
        if (bVar1) {
          piVar6 = &__anon_973094272;
        }
        else if ((uVar27 == 0 && uVar26 == 0) && (uVar22 == 0 && uVar18 == 0)) {
          piVar6 = &__anon_973094274;
        }
        else {
          piVar6 = &__anon_973094277;
          if ((int)uVar23 < 0) {
            piVar6 = &__anon_973094276;
          }
        }
        if (((piVar6[1] & 1U) == 0) || (*piVar6 != 0)) {
          uVar11 = puVar16[1];
          uVar9 = *puVar16;
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
          uVar18 = uVar4 & 0x7fffffff;
          uVar14 = uVar11;
          if (uVar11 == 0) {
            uVar14 = uVar9;
          }
          bVar1 = 0x7fff0000 < uVar18;
          if ((uVar18 ^ 0x7fff0000) == 0) {
            bVar1 = uVar8 != 0;
          }
          if (uVar8 == 0 && (uVar18 ^ 0x7fff0000) == 0) {
            bVar1 = uVar14 != 0;
          }
          if (bVar1) {
            piVar6 = &__anon_973094272;
          }
          else if ((uVar9 == 0 && uVar8 == 0) && (uVar11 == 0 && uVar18 == 0)) {
            piVar6 = &__anon_973094274;
          }
          else {
            piVar6 = &__anon_973094277;
            if ((int)uVar4 < 0) {
              piVar6 = &__anon_973094276;
            }
          }
          if (((piVar6[1] & 1U) != 0) && (*piVar6 == 0)) {
            a_03.lo._0_4_ = &local_248;
            b_03.hi._0_4_ = *puVar13;
            b_03.lo = a.lo._4_4_[1];
            b_03.hi._4_4_ = puVar13[1];
            a_03.lo._4_4_ = a.lo._4_4_;
            a_03.hi = *a.lo._4_4_;
            __multf3(a_03,b_03);
            puVar10[3] = local_23c;
            puVar10[2] = local_240;
            puVar10[1] = local_244;
            *puVar10 = local_248;
            return;
          }
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u112 m@[???]
                       Unresolved local var: u15 e@[???] */
          uVar18 = (uVar24 & 0x7fffffff) >> 0x10;
          uVar14 = uVar28;
          if (uVar18 == 0x7fff) {
            iVar12 = 0;
            if ((uVar25 == 0 && uVar20 == 0) && (uVar28 == 0 && (uVar24 & 0xffff) == 0)) {
              uVar14 = 0;
            }
            if ((uVar25 == 0 && uVar20 == 0) && (uVar28 == 0 && (uVar24 & 0xffff) == 0)) {
              uVar25 = 0;
            }
          }
          else if (uVar18 == 0) {
            if ((uVar25 == 0 && uVar20 == 0) && (uVar28 == 0 && (uVar24 & 0xffff) == 0)) {
              uVar25 = 0;
              iVar12 = 0;
              uVar14 = 0;
            }
            else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
                    /* Unresolved local var: bool is_shl@[???] */
              local_2b8[0x10] = uVar25;
              local_2b8[0x11] = uVar28;
              local_2b8[0x12] = uVar20;
              local_2b8[0x13] = uVar24;
              local_2b8[0xf] = 0;
              local_2b8[0xe] = 0;
              local_2b8[0xd] = 0;
              local_2b8[0xc] = 0;
              uVar17 = uVar24 << 0x10 | uVar20 >> 0x10;
              uVar14 = uVar28 << 0x10 | uVar25 >> 0x10;
              uVar18 = LZCOUNT(uVar20 << 0x10 | uVar28 >> 0x10) + 0x20;
              if (uVar17 != 0) {
                uVar18 = LZCOUNT(uVar17);
              }
              iVar12 = LZCOUNT(uVar25 << 0x10) + 0x20;
              if (uVar14 != 0) {
                iVar12 = LZCOUNT(uVar14);
              }
              uVar25 = iVar12 + 0x40;
              if ((uVar28 | uVar20) >> 0x10 != 0 || ((uVar20 | uVar24) & 0xffff) != 0) {
                uVar25 = uVar18;
              }
              uVar28 = uVar25 + 1;
              iVar12 = -0x3ffe - uVar25;
              bVar1 = 0x6e < (uVar25 & 0x7f);
              uVar17 = uVar28 & 0x1f ^ 0x1f;
              iVar15 = -(uVar28 >> 3 & 0xc);
              uVar20 = *(uint *)((int)local_2b8 + iVar15 + 0x48);
              uVar14 = *(int *)((int)local_2b8 + iVar15 + 0x4c) << (uVar28 & 0x1f) |
                       (uVar20 >> 1) >> uVar17;
              uVar21 = *(uint *)((int)local_2b8 + iVar15 + 0x44);
              uVar18 = *(uint *)((int)local_2b8 + iVar15 + 0x40);
              if (bVar1) {
                uVar14 = 0;
              }
              uVar25 = uVar18 << (uVar28 & 0x1f);
              if (bVar1) {
                uVar25 = 0;
              }
              uVar20 = uVar20 << (uVar28 & 0x1f) | (uVar21 >> 1) >> uVar17;
              uVar24 = uVar24 & 0x80000000 | uVar14 & 0xffff | 0x3ffe0000;
              if (bVar1) {
                uVar20 = 0;
              }
              uVar14 = uVar21 << (uVar28 & 0x1f) | (uVar18 >> 1) >> uVar17;
              if (bVar1) {
                uVar14 = 0;
              }
            }
          }
          else {
            uVar28 = uVar24 >> 0x10;
            uVar24 = uVar24 & 0x8000ffff | 0x3ffe0000;
            iVar12 = (uVar28 & 0x7fff) - 0x3ffe;
          }
                    /* Unresolved local var: u15 e@[???]
                       Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u112 m@[???] */
          uVar28 = (uVar23 & 0x7fffffff) >> 0x10;
          local_230 = uVar20;
          local_238 = uVar25;
          local_22c = uVar24;
          local_234 = uVar14;
          uVar18 = uVar22;
          if (uVar28 == 0x7fff) {
            iVar15 = 0;
            if ((uVar27 == 0 && uVar26 == 0) && (uVar22 == 0 && (uVar23 & 0xffff) == 0)) {
              uVar18 = 0;
            }
            if ((uVar27 == 0 && uVar26 == 0) && (uVar22 == 0 && (uVar23 & 0xffff) == 0)) {
              uVar27 = 0;
            }
          }
          else if (uVar28 == 0) {
            if ((uVar27 == 0 && uVar26 == 0) && (uVar22 == 0 && (uVar23 & 0xffff) == 0)) {
              uVar27 = 0;
              iVar15 = 0;
              uVar18 = 0;
            }
            else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
                    /* Unresolved local var: bool is_shl@[???] */
              local_2b8[8] = uVar27;
              local_2b8[9] = uVar22;
              local_2b8[10] = uVar26;
              local_2b8[0xb] = uVar23;
              local_2b8[7] = 0;
              local_2b8[6] = 0;
              local_2b8[5] = 0;
              local_2b8[4] = 0;
              uVar17 = uVar23 << 0x10 | uVar26 >> 0x10;
              uVar18 = uVar22 << 0x10 | uVar27 >> 0x10;
              uVar28 = LZCOUNT(uVar26 << 0x10 | uVar22 >> 0x10) + 0x20;
              if (uVar17 != 0) {
                uVar28 = LZCOUNT(uVar17);
              }
              iVar15 = LZCOUNT(uVar27 << 0x10) + 0x20;
              if (uVar18 != 0) {
                iVar15 = LZCOUNT(uVar18);
              }
              uVar18 = iVar15 + 0x40;
              if ((uVar22 | uVar26) >> 0x10 != 0 || ((uVar26 | uVar23) & 0xffff) != 0) {
                uVar18 = uVar28;
              }
              uVar28 = uVar18 + 1;
              iVar15 = -0x3ffe - uVar18;
              bVar1 = 0x6e < (uVar18 & 0x7f);
              uVar17 = uVar28 & 0x1f ^ 0x1f;
              iVar19 = -(uVar28 >> 3 & 0xc);
              uVar26 = *(uint *)((int)local_2b8 + iVar19 + 0x28);
              uVar22 = *(int *)((int)local_2b8 + iVar19 + 0x2c) << (uVar28 & 0x1f) |
                       (uVar26 >> 1) >> uVar17;
              uVar21 = *(uint *)((int)local_2b8 + iVar19 + 0x24);
              uVar18 = *(uint *)((int)local_2b8 + iVar19 + 0x20);
              if (bVar1) {
                uVar22 = 0;
              }
              uVar27 = uVar18 << (uVar28 & 0x1f);
              if (bVar1) {
                uVar27 = 0;
              }
              uVar26 = uVar26 << (uVar28 & 0x1f) | (uVar21 >> 1) >> uVar17;
              uVar23 = uVar23 & 0x80000000 | uVar22 & 0xffff | 0x3ffe0000;
              if (bVar1) {
                uVar26 = 0;
              }
              uVar18 = uVar21 << (uVar28 & 0x1f) | (uVar18 >> 1) >> uVar17;
              if (bVar1) {
                uVar18 = 0;
              }
            }
          }
          else {
            uVar28 = uVar23 >> 0x10;
            uVar23 = uVar23 & 0x8000ffff | 0x3ffe0000;
            iVar15 = (uVar28 & 0x7fff) - 0x3ffe;
          }
                    /* Unresolved local var: u15 e@[???]
                       Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u112 m@[???] */
          uVar28 = (uVar4 & 0x7fffffff) >> 0x10;
          local_220 = uVar26;
          local_228 = uVar27;
          local_21c = uVar23;
          local_224 = uVar18;
          uVar22 = uVar11;
          if (uVar28 == 0x7fff) {
            iVar19 = 0;
            if ((uVar9 == 0 && uVar8 == 0) && (uVar11 == 0 && (uVar4 & 0xffff) == 0)) {
              uVar22 = 0;
            }
            if ((uVar9 == 0 && uVar8 == 0) && (uVar11 == 0 && (uVar4 & 0xffff) == 0)) {
              uVar9 = 0;
            }
          }
          else if (uVar28 == 0) {
            if ((uVar9 == 0 && uVar8 == 0) && (uVar11 == 0 && (uVar4 & 0xffff) == 0)) {
              uVar9 = 0;
              iVar19 = 0;
              uVar22 = 0;
            }
            else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
                    /* Unresolved local var: bool is_shl@[???] */
              local_2b8[0] = uVar9;
              local_2b8[1] = uVar11;
              local_2b8[2] = uVar8;
              local_2b8[3] = uVar4;
              uVar17 = uVar4 << 0x10 | uVar8 >> 0x10;
              uVar22 = uVar11 << 0x10 | uVar9 >> 0x10;
              uVar28 = LZCOUNT(uVar8 << 0x10 | uVar11 >> 0x10) + 0x20;
              if (uVar17 != 0) {
                uVar28 = LZCOUNT(uVar17);
              }
              iVar19 = LZCOUNT(uVar9 << 0x10) + 0x20;
              if (uVar22 != 0) {
                iVar19 = LZCOUNT(uVar22);
              }
              uVar22 = iVar19 + 0x40;
              if ((uVar11 | uVar8) >> 0x10 != 0 || ((uVar8 | uVar4) & 0xffff) != 0) {
                uVar22 = uVar28;
              }
              uVar9 = uVar22 + 1;
              iVar19 = -0x3ffe - uVar22;
              uVar11 = uVar9 & 0x1f ^ 0x1f;
              iVar2 = -(uVar9 >> 3 & 0xc);
              uVar8 = *(uint *)((int)local_2b8 + iVar2 + 8);
              uVar28 = *(int *)((int)local_2b8 + iVar2 + 0xc) << (uVar9 & 0x1f) |
                       (uVar8 >> 1) >> uVar11;
              uVar17 = *(uint *)((int)local_2b8 + iVar2 + 4);
              uVar8 = uVar8 << (uVar9 & 0x1f) | (uVar17 >> 1) >> uVar11;
              bVar1 = 0x6e < (uVar22 & 0x7f);
              if (bVar1) {
                uVar28 = 0;
                uVar8 = 0;
              }
              uVar22 = uVar17 << (uVar9 & 0x1f) | (*(uint *)((int)local_2b8 + iVar2) >> 1) >> uVar11
              ;
              uVar9 = *(uint *)((int)local_2b8 + iVar2) << (uVar9 & 0x1f);
              if (bVar1) {
                uVar22 = 0;
              }
              uVar4 = uVar4 & 0x80000000 | uVar28 & 0xffff | 0x3ffe0000;
              if (bVar1) {
                uVar9 = 0;
              }
            }
          }
          else {
            uVar28 = uVar4 >> 0x10;
            uVar4 = uVar4 & 0x8000ffff | 0x3ffe0000;
            iVar19 = (uVar28 & 0x7fff) - 0x3ffe;
          }
          x_01._8_4_ = iVar15 + iVar12;
          if (x_01._8_4_ - iVar19 < 0xe3) {
            x_00._0_4_ = &local_208;
            x_00._4_4_ = &local_218;
            x_00._12_4_ = iVar19;
            x_00._8_4_ = -(x_01._8_4_ - iVar19);
            local_218 = uVar9;
            local_214 = uVar22;
            local_210 = uVar8;
            local_20c = uVar4;
            ldexp__func_39((f128)x_00,in_stack_fffffcb0);
            local_2fc = local_1fc;
            local_304 = local_200;
            local_2ec = local_204;
            local_308 = local_208;
          }
          else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
            local_2fc = uVar4 & 0x80000000 | 0x10000;
            local_304 = 0;
            local_308 = 0;
            local_2ec = 0;
          }
                    /* Unresolved local var: f128 p@[???]
                       Unresolved local var: f128 ha@[???]
                       Unresolved local var: f128 la@[???]
                       Unresolved local var: f128 hb@[???]
                       Unresolved local var: f128 lb@[???]
                       Unresolved local var: compiler_rt.fma.dd128 ret@[???]
                       Unresolved local var: f128 q@[???] */
          a_04.lo._0_4_ = &local_138;
          uVar3 = 0;
          uVar5 = 0x800000;
          a_04.hi._4_4_ = local_234;
          a_04.hi._0_4_ = local_238;
          b_04.lo._4_4_ = local_22c;
          b_04.lo._0_4_ = local_230;
          b_04.hi._0_4_ = 0;
          b_04.hi._4_4_ = 0x800000;
          a_04.lo._4_4_ = 0x40380000;
          uVar4 = local_234;
          uVar8 = local_230;
          uVar9 = local_22c;
          __multf3(a_04,b_04);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          a_05._0_4_ = &local_38;
          a_05._4_4_ = &local_58;
          a_05._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          local_40 = local_130;
          local_3c = local_12c ^ 0x80000000;
          local_44 = local_134;
          local_48 = local_138;
          b_05._4_4_ = uVar9;
          b_05._0_4_ = uVar8;
          b_05._8_4_ = uVar3;
          b_05._12_4_ = uVar5;
          a_05._12_4_ = uVar4;
          local_58 = uVar25;
          local_54 = uVar14;
          local_50 = uVar20;
          local_4c = uVar24;
          add_f128((f128)a_05,(f128)b_05);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_40 = local_130;
          a_06._0_4_ = &local_38;
          a_06._4_4_ = &local_58;
          a_06._8_4_ = &local_48;
          local_3c = local_12c;
          local_44 = local_134;
          local_48 = local_138;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_2c;
          local_50 = local_30;
          local_54 = local_34;
          local_58 = local_38;
          b_06._4_4_ = uVar9;
          b_06._0_4_ = uVar8;
          b_06._8_4_ = uVar3;
          b_06._12_4_ = uVar5;
          a_06._12_4_ = local_2c;
          add_f128((f128)a_06,(f128)b_06);
          uVar11 = local_2c;
          uVar22 = local_30;
          uVar28 = local_34;
          uVar4 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          a_07._0_4_ = &local_38;
          a_07._4_4_ = &local_58;
          a_07._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          local_40 = local_30;
          local_3c = local_2c ^ 0x80000000;
          local_44 = local_34;
          local_48 = local_38;
          b_07._4_4_ = uVar9;
          b_07._0_4_ = uVar8;
          b_07._8_4_ = uVar3;
          b_07._12_4_ = uVar5;
          a_07._12_4_ = local_30;
          local_58 = uVar25;
          local_54 = uVar14;
          local_50 = uVar20;
          local_4c = uVar24;
          add_f128((f128)a_07,(f128)b_07);
          uVar17 = local_2c;
          uVar9 = local_30;
          uVar20 = local_34;
          uVar24 = local_38;
          a_08.lo._0_4_ = &local_128;
          uVar5 = 0x800000;
          uVar3 = 0;
          a_08.hi._4_4_ = local_224;
          a_08.hi._0_4_ = local_228;
          b_08.lo._4_4_ = local_21c;
          b_08.lo._0_4_ = local_220;
          b_08.hi._0_4_ = 0;
          b_08.hi._4_4_ = 0x800000;
          a_08.lo._4_4_ = 0x40380000;
          uVar8 = local_224;
          uVar29 = local_220;
          uVar30 = local_21c;
          __multf3(a_08,b_08);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          a_09._0_4_ = &local_38;
          a_09._4_4_ = &local_58;
          a_09._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          local_40 = local_120;
          local_3c = local_11c ^ 0x80000000;
          local_44 = local_124;
          local_48 = local_128;
          b_09._4_4_ = uVar30;
          b_09._0_4_ = uVar29;
          b_09._8_4_ = uVar3;
          b_09._12_4_ = uVar5;
          a_09._12_4_ = uVar8;
          local_58 = uVar27;
          local_54 = uVar18;
          local_50 = uVar26;
          local_4c = uVar23;
          add_f128((f128)a_09,(f128)b_09);
          a_10._0_4_ = &local_38;
          a_10._4_4_ = &local_58;
          a_10._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_3c = local_11c;
          local_40 = local_120;
          local_44 = local_124;
          local_48 = local_128;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_2c;
          local_50 = local_30;
          local_54 = local_34;
          local_58 = local_38;
          b_10._4_4_ = uVar30;
          b_10._0_4_ = uVar29;
          b_10._8_4_ = uVar3;
          b_10._12_4_ = uVar5;
          a_10._12_4_ = local_2c;
          a_10._12_4_ = local_2c;
          add_f128((f128)a_10,(f128)b_10);
          uVar21 = local_2c;
          uVar14 = local_30;
          uVar25 = local_34;
          uVar8 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          a_11._0_4_ = &local_38;
          a_11._4_4_ = &local_58;
          a_11._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          local_40 = local_30;
          local_3c = local_2c ^ 0x80000000;
          local_44 = local_34;
          local_48 = local_38;
          b_11._4_4_ = uVar30;
          b_11._0_4_ = uVar29;
          b_11._8_4_ = uVar3;
          b_11._12_4_ = uVar5;
          a_11._12_4_ = a_10._12_4_;
          local_58 = uVar27;
          local_54 = uVar18;
          local_50 = uVar26;
          local_4c = uVar23;
          add_f128((f128)a_11,(f128)b_11);
          a_10._12_4_ = local_2c;
          uVar27 = local_30;
          uVar18 = local_34;
          uVar23 = local_38;
          local_fc = uVar21;
          local_100 = uVar14;
          local_108 = uVar8;
          local_104 = uVar25;
          a_12.lo._0_4_ = &local_f8;
          local_110 = uVar22;
          local_10c = uVar11;
          local_118 = uVar4;
          local_114 = uVar28;
          a_12.hi._4_4_ = uVar28;
          a_12.hi._0_4_ = uVar4;
          b_12.lo._4_4_ = uVar11;
          b_12.lo._0_4_ = uVar22;
          b_12.hi._0_4_ = uVar8;
          b_12.hi._4_4_ = uVar25;
          a_12.lo._4_4_ = uVar14;
          uVar26 = uVar14;
          __multf3(a_12,b_12);
          local_dc = uVar11;
          local_cc = a_10._12_4_;
          a_13.lo._0_4_ = &local_c8;
          local_e0 = uVar22;
          local_e8 = uVar4;
          local_e4 = uVar28;
          local_d0 = uVar27;
          local_d4 = uVar18;
          local_d8 = uVar23;
          a_13.hi._4_4_ = uVar28;
          a_13.hi._0_4_ = uVar4;
          b_13.lo._4_4_ = uVar11;
          b_13.lo._0_4_ = uVar22;
          b_13.hi._0_4_ = uVar23;
          b_13.hi._4_4_ = uVar18;
          a_13.lo._4_4_ = uVar26;
          __multf3(a_13,b_13);
          a_14.lo._0_4_ = &local_98;
          local_ac = uVar17;
          local_a0 = uVar14;
          local_b0 = uVar9;
          local_b4 = uVar20;
          local_b8 = uVar24;
          local_9c = uVar21;
          local_a4 = uVar25;
          local_a8 = uVar8;
          a_14.hi._4_4_ = uVar20;
          a_14.hi._0_4_ = uVar24;
          b_14.lo._4_4_ = uVar17;
          b_14.lo._0_4_ = uVar9;
          b_14.hi._0_4_ = uVar8;
          b_14.hi._4_4_ = uVar25;
          a_14.lo._4_4_ = uVar14;
          uVar30 = uVar9;
          uVar31 = uVar17;
          __multf3(a_14,b_14);
          a_15._0_4_ = &local_38;
          a_15._4_4_ = &local_58;
          a_15._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_bc;
          local_50 = local_c0;
          local_54 = local_c4;
          local_58 = local_c8;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_3c = local_8c;
          local_40 = local_90;
          local_44 = local_94;
          local_48 = local_98;
          b_15._4_4_ = uVar31;
          b_15._0_4_ = uVar30;
          b_15._8_4_ = uVar8;
          b_15._12_4_ = uVar25;
          a_15._12_4_ = local_8c;
          add_f128((f128)a_15,(f128)b_15);
          uVar21 = local_2c;
          uVar22 = local_30;
          uVar28 = local_34;
          uVar4 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          a_16._0_4_ = &local_38;
          a_16._4_4_ = &local_58;
          a_16._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_3c = local_2c;
          local_40 = local_30;
          local_44 = local_34;
          local_48 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_ec;
          local_50 = local_f0;
          local_54 = local_f4;
          local_58 = local_f8;
          b_16._4_4_ = uVar31;
          b_16._0_4_ = uVar30;
          b_16._8_4_ = uVar8;
          b_16._12_4_ = uVar25;
          a_16._12_4_ = local_8c;
          add_f128((f128)a_16,(f128)b_16);
          uVar29 = local_2c;
          uVar11 = local_30;
          uVar14 = local_34;
          uVar26 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          a_17._0_4_ = &local_38;
          a_17._4_4_ = &local_58;
          a_17._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_ec;
          local_50 = local_f0;
          local_58 = local_f8;
          local_54 = local_f4;
          local_3c = local_2c ^ 0x80000000;
          local_40 = local_30;
          local_44 = local_34;
          local_48 = local_38;
          b_17._4_4_ = uVar31;
          b_17._0_4_ = uVar30;
          b_17._8_4_ = uVar8;
          b_17._12_4_ = uVar25;
          a_17._12_4_ = local_30;
          add_f128((f128)a_17,(f128)b_17);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_3c = uVar21;
          a_18._0_4_ = &local_38;
          a_18._4_4_ = &local_58;
          a_18._8_4_ = &local_48;
          local_40 = uVar22;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_2c;
          local_50 = local_30;
          local_54 = local_34;
          local_58 = local_38;
          local_44 = uVar28;
          local_48 = uVar4;
          b_18._4_4_ = uVar31;
          b_18._0_4_ = uVar30;
          b_18._8_4_ = uVar8;
          b_18._12_4_ = uVar25;
          a_18._12_4_ = local_2c;
          add_f128((f128)a_18,(f128)b_18);
          uVar28 = local_2c;
          uVar25 = local_30;
          uVar8 = local_34;
          uVar4 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          a_19.lo._0_4_ = &local_68;
          local_7c = uVar17;
          local_70 = uVar27;
          local_80 = uVar9;
          local_84 = uVar20;
          local_88 = uVar24;
          local_6c = a_10._12_4_;
          local_74 = uVar18;
          local_78 = uVar23;
          a_19.hi._4_4_ = uVar20;
          a_19.hi._0_4_ = uVar24;
          b_19.lo._4_4_ = uVar17;
          b_19.lo._0_4_ = uVar9;
          b_19.hi._0_4_ = uVar23;
          b_19.hi._4_4_ = uVar18;
          a_19.lo._4_4_ = uVar27;
          __multf3(a_19,b_19);
          a_20._0_4_ = &local_38;
          a_20._4_4_ = &local_58;
          a_20._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = uVar28;
          local_50 = uVar25;
          local_54 = uVar8;
          local_58 = uVar4;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_3c = local_5c;
          local_40 = local_60;
          local_44 = local_64;
          local_48 = local_68;
          b_20._4_4_ = uVar17;
          b_20._0_4_ = uVar9;
          b_20._8_4_ = uVar23;
          b_20._12_4_ = uVar18;
          a_20._12_4_ = local_5c;
          add_f128((f128)a_20,(f128)b_20);
          uVar25 = local_2c;
          uVar20 = local_30;
          uVar8 = local_34;
          uVar4 = local_38;
          a_21._0_4_ = &local_1d8;
          a_21._4_4_ = &local_1f8;
          a_21._8_4_ = &local_1e8;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_1ec = uVar29;
          local_1f0 = uVar11;
          local_1f8 = uVar26;
          local_1f4 = uVar14;
          local_1dc = local_2fc;
          local_1e0 = local_304;
          local_1e4 = local_2ec;
          local_1e8 = local_308;
          b_21._4_4_ = uVar17;
          b_21._0_4_ = uVar9;
          b_21._8_4_ = uVar23;
          b_21._12_4_ = uVar18;
          a_21._12_4_ = local_5c;
          dd_add128((f128)a_21,(f128)b_21);
          uVar24 = local_1d4;
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
          if (local_1d4 == 0) {
            uVar24 = local_1d8;
          }
          uVar28 = local_1cc & 0x7fffffff;
          bVar1 = 0x7fff0000 < uVar28;
          if ((uVar28 ^ 0x7fff0000) == 0) {
            bVar1 = local_1d0 != 0;
          }
          if (local_1d0 == 0 && (uVar28 ^ 0x7fff0000) == 0) {
            bVar1 = uVar24 != 0;
          }
          if (bVar1) {
            piVar6 = &__anon_973094272;
          }
          else if ((local_1d8 == 0 && local_1d0 == 0) && (local_1d4 == 0 && uVar28 == 0)) {
            piVar6 = &__anon_973094274;
          }
          else {
            piVar6 = &__anon_973094277;
            if ((int)local_1cc < 0) {
              piVar6 = &__anon_973094276;
            }
          }
          if (((piVar6[1] & 1U) != 0) && (*piVar6 == 0)) {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            a_22._0_4_ = &local_38;
            a_22._4_4_ = &local_58;
            a_22._8_4_ = &local_48;
            local_40 = local_304;
            local_3c = local_2fc;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            local_44 = local_2ec;
            local_48 = local_308;
            local_4c = uVar29;
            local_50 = uVar11;
            local_54 = uVar14;
            local_58 = uVar26;
            b_22._4_4_ = uVar17;
            b_22._0_4_ = uVar9;
            b_22._8_4_ = uVar23;
            b_22._12_4_ = uVar18;
            a_22._12_4_ = local_5c;
            add_f128((f128)a_22,(f128)b_22);
            uVar14 = local_2c;
            uVar28 = local_30;
            uVar26 = local_34;
            uVar24 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            x_01._0_4_ = &local_1a8;
            x_01._4_4_ = &local_1b8;
            local_1ac = uVar25;
            local_1b0 = uVar20;
            local_1b4 = uVar8;
            local_1b8 = uVar4;
            x_01._12_4_ = local_5c;
            ldexp__func_39((f128)x_01,uVar9);
            a_23._0_4_ = &local_38;
            a_23._4_4_ = &local_58;
            a_23._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            local_4c = uVar14;
            local_50 = uVar28;
            local_54 = uVar26;
            local_58 = uVar24;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            local_3c = local_19c;
            local_40 = local_1a0;
            local_44 = local_1a4;
            local_48 = local_1a8;
            b_23._4_4_ = uVar17;
            b_23._0_4_ = uVar9;
            b_23._8_4_ = uVar23;
            b_23._12_4_ = uVar18;
            a_23._12_4_ = local_19c;
            add_f128((f128)a_23,(f128)b_23);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
            puVar10[3] = local_2c;
            puVar10[2] = local_30;
            puVar10[1] = local_34;
            *puVar10 = local_38;
            return;
          }
          a_24._0_4_ = &local_188;
          a_24._4_4_ = auStack_1c8;
          local_190 = uVar20;
          local_198 = uVar4;
          local_18c = uVar25;
          local_194 = uVar8;
          a_24._8_4_ = &local_198;
          b_24._4_4_ = uVar17;
          b_24._0_4_ = uVar9;
          b_24._8_4_ = uVar23;
          b_24._12_4_ = uVar18;
          a_24._12_4_ = local_5c;
          add_adjusted128((f128)a_24,(f128)b_24);
          uVar24 = local_1cc;
          iVar7 = ilogb__func_38();
          if (iVar7 + x_01._8_4_ < -0x3ffe) {
            a_26._0_4_ = &local_148;
            a_26._4_4_ = &local_158;
            a_26._8_4_ = &local_188;
            local_150 = local_1d0;
            local_158 = local_1d8;
            local_14c = local_1cc;
            local_154 = local_1d4;
            b_26._4_4_ = uVar17;
            b_26._0_4_ = uVar9;
            b_26._8_4_ = uVar23;
            b_26._12_4_ = uVar18;
            a_26._12_4_ = x_01._8_4_;
            add_and_denorm128((f128)a_26,(f128)b_26,uVar27);
            puVar10[3] = local_13c;
            puVar10[2] = local_140;
            puVar10[1] = local_144;
            *puVar10 = local_148;
            return;
          }
          a_25._4_4_ = &local_58;
          a_25._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_4c = local_1cc;
          local_50 = local_1d0;
          local_54 = local_1d4;
          local_58 = local_1d8;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
          local_3c = local_17c;
          a_25._0_4_ = &local_38;
          local_40 = local_180;
          local_44 = local_184;
          local_48 = local_188;
          b_25._4_4_ = uVar17;
          b_25._0_4_ = uVar9;
          b_25._8_4_ = uVar23;
          b_25._12_4_ = uVar18;
          a_25._12_4_ = uVar24;
          add_f128((f128)a_25,(f128)b_25);
          x_02._0_4_ = &local_168;
          x_02._4_4_ = &local_178;
          local_16c = local_2c;
          local_170 = local_30;
          local_174 = local_34;
          local_178 = local_38;
          x_02._12_4_ = uVar24;
          x_02._8_4_ = x_01._8_4_;
          ldexp__func_39((f128)x_02,uVar9);
          puVar10[3] = local_15c;
          puVar10[2] = local_160;
          puVar10[1] = local_164;
          *puVar10 = local_168;
          return;
        }
      }
      uVar24 = *(uint *)((int)a.lo._4_4_ + 0xc);
      uVar4 = *puVar13;
      uVar8 = puVar13[1];
      uVar23 = (uint)a.lo._4_4_[1];
      a_01.lo._0_4_ = &local_258;
      b_01.hi._0_4_ = uVar4;
      b_01.lo = a.lo._4_4_[1];
      b_01.hi._4_4_ = uVar8;
      a_01.lo._4_4_ = a.lo._4_4_;
      a_01.hi = *a.lo._4_4_;
      __multf3(a_01,b_01);
      local_48 = *puVar16;
      local_44 = puVar16[1];
      local_40 = puVar16[2];
      a_02._12_4_ = puVar16[3];
      a_02._4_4_ = &local_58;
      a_02._8_4_ = &local_48;
      a_02._0_4_ = &local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      local_4c = local_24c;
      local_50 = local_250;
      local_54 = local_254;
      local_58 = local_258;
      b_02._4_4_ = uVar24;
      b_02._0_4_ = uVar23;
      b_02._8_4_ = uVar4;
      b_02._12_4_ = uVar8;
      local_3c = a_02._12_4_;
      add_f128((f128)a_02,(f128)b_02);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
      puVar10[3] = local_2c;
      puVar10[2] = local_30;
      puVar10[1] = local_34;
      *puVar10 = local_38;
    }
  }
  return;
}

