
void fma_f128(f128 z)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  compiler_rt_f128__struct_0_Abi__struct_1 b_06;
  compiler_rt_f128__struct_0_Abi__struct_1 b_07;
  compiler_rt_f128__struct_0_Abi__struct_1 b_08;
  compiler_rt_f128__struct_0_Abi__struct_1 b_09;
  u64 uVar1;
  uint uVar2;
  uint *in_r0;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int *piVar7;
  i32 iVar8;
  uint uVar9;
  undefined4 extraout_r1;
  uint in_r2;
  int iVar10;
  uint in_r3;
  uint *scale;
  undefined8 *puVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  bool bVar19;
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
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint *in_stack_00000018;
  undefined4 local_2b8;
  undefined4 local_2b4;
  undefined4 local_2b0;
  uint local_2ac;
  uint local_2a0;
  uint local_29c;
  uint local_298;
  uint local_294;
  uint local_290;
  uint local_284;
  uint local_270 [20];
  undefined8 local_220 [2];
  undefined8 auStack_210 [2];
  uint local_200;
  uint uStack_1fc;
  uint uStack_1f8;
  uint uStack_1f4;
  uint local_1f0;
  uint local_1ec;
  uint local_1e8;
  uint local_1e4;
  undefined4 local_1e0;
  undefined4 local_1dc;
  undefined4 local_1d8;
  uint local_1d4;
  undefined4 local_1c0;
  undefined4 local_1bc;
  undefined4 local_1b8;
  uint local_1b4;
  int local_1b0;
  int local_1ac;
  int iStack_1a8;
  uint uStack_1a4;
  u64 local_190;
  undefined4 local_188;
  undefined4 local_184;
  uint local_180;
  uint local_17c;
  uint local_178;
  uint local_174;
  undefined4 local_170;
  undefined4 uStack_16c;
  uint local_160 [4];
  uint local_150;
  uint local_14c;
  uint local_148;
  uint local_144;
  undefined4 local_140;
  undefined4 uStack_13c;
  undefined1 auStack_130 [16];
  uint auStack_120 [4];
  int local_110;
  int local_10c;
  int iStack_108;
  uint uStack_104;
  uint auStack_100 [4];
  undefined1 local_f0 [8];
  undefined4 uStack_e8;
  undefined4 uStack_e4;
  undefined1 local_e0 [8];
  undefined4 uStack_d8;
  undefined4 uStack_d4;
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined1 local_a0 [16];
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  ulonglong local_78;
  uint local_70;
  uint uStack_6c;
  uint local_68;
  uint local_64;
  
                    /* Unresolved local var: compiler_rt.fma.dd128 r@[DW_OP_breg13(sp): +328]
                       Unresolved local var: f128 adj@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x1@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: f128 xs@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x2@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: f128 ys@[???]
                       Unresolved local var: math.frexp.Frexp(f128) x3@[???]
                       Unresolved local var: i32 ez@[???]
                       Unresolved local var: f128 zs@[???]
                       Unresolved local var: i32 spread@[???]
                       Unresolved local var: compiler_rt.fma.dd128 xy@[???] */
  uVar3 = ~in_stack_00000004;
  bVar19 = (uVar3 & 0x7fff0000) != 0;
  if (bVar19) {
    uVar3 = in_stack_00000014 & 0x7fff0000;
  }
  if (bVar19 && uVar3 != 0x7fff0000) {
    uVar3 = in_stack_00000018[3];
    if ((~uVar3 & 0x7fff0000) == 0) {
      local_70 = *in_stack_00000018;
      uStack_6c = in_stack_00000018[1];
      local_68 = in_stack_00000018[2];
      local_64 = in_stack_00000018[3];
      goto LAB_00041c1c;
    }
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    uVar4 = in_stack_00000018[2];
    uVar5 = in_stack_00000004 & 0x7fffffff;
    local_294 = in_stack_0000000c;
    if (uVar5 < 0x7fff0000 ||
        0x7fff0000 - uVar5 < (uint)(-in_stack_00000000 < (uint)(-in_r3 < (uint)(in_r2 == 0)))) {
      if ((in_r2 == 0 && in_stack_00000000 == 0) && (in_r3 == 0 && uVar5 == 0)) {
        piVar7 = (int *)&__anon_1006648208;
        uVar5 = 1;
      }
      else {
        piVar7 = (int *)&__anon_1006648211;
        if ((int)in_stack_00000004 < 0) {
          piVar7 = (int *)&__anon_1006648210;
        }
        uVar5 = piVar7[1];
        if ((uVar5 & 1) == 0) goto LAB_00041af8;
      }
      if (*piVar7 != 0) goto LAB_00041af8;
    }
    else {
LAB_00041af8:
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
      uVar6 = in_stack_00000014 & 0x7fffffff;
      uVar5 = 0xffffffff;
      local_298 = in_stack_00000014;
      local_29c = in_stack_00000010;
      if (uVar6 < 0x7fff0000 ||
          0x7fff0000 - uVar6 <
          (uint)(-in_stack_00000010 < (uint)(-in_stack_0000000c < (uint)(in_stack_00000008 == 0))))
      {
        if ((in_stack_00000008 == 0 && in_stack_00000010 == 0) &&
            (in_stack_0000000c == 0 && uVar6 == 0)) {
          piVar7 = (int *)&__anon_1006648208;
        }
        else {
          piVar7 = (int *)&__anon_1006648211;
          if ((int)in_stack_00000014 < 0) {
            piVar7 = (int *)&__anon_1006648210;
          }
        }
      }
      else {
        piVar7 = (int *)&__anon_1006648206;
      }
      if (((piVar7[1] & 1U) == 0) || (*piVar7 != 0)) {
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bAbs@[???] */
        uVar6 = uVar3 & 0x7fffffff;
        local_2a0 = in_stack_00000018[1];
        uVar5 = *in_stack_00000018;
        if (uVar6 < 0x7fff0000 ||
            0x7fff0000 - uVar6 < (uint)(-uVar4 < (uint)(-local_2a0 < (uint)(uVar5 == 0)))) {
          if ((uVar5 == 0 && uVar4 == 0) && (local_2a0 == 0 && uVar6 == 0)) {
            piVar7 = (int *)&__anon_1006648208;
          }
          else {
            piVar7 = (int *)&__anon_1006648211;
            if ((int)uVar3 < 0) {
              piVar7 = (int *)&__anon_1006648210;
            }
          }
        }
        else {
          piVar7 = (int *)&__anon_1006648206;
        }
        if (((piVar7[1] & 1U) != 0) && (*piVar7 == 0)) {
          b_00.lo._4_4_ = in_stack_00000004;
          b_00.lo._0_4_ = in_stack_00000000;
          b_00.hi._0_4_ = in_stack_00000008;
          b_00.hi._4_4_ = in_stack_0000000c;
          a_00.lo._4_4_ = piVar7;
          a_00.lo._0_4_ = &local_200;
          a_00.hi._4_4_ = in_r3;
          a_00.hi._0_4_ = in_r2;
          __multf3(a_00,b_00);
          *in_r0 = local_200;
          in_r0[1] = uStack_1fc;
          in_r0[2] = uStack_1f8;
          in_r0[3] = uStack_1f4;
          return;
        }
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u128 v@[???]
                       Unresolved local var: u112 m@[???]
                       Unresolved local var: u15 e@[???] */
        uVar6 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
        if (uVar6 == 0x7fff) {
          iVar10 = 0;
          if ((in_r2 == 0 && in_stack_00000000 == 0) &&
              (in_r3 == 0 && (in_stack_00000004 & 0xffff) == 0)) {
            in_r2 = 0;
            in_r3 = 0;
          }
          local_284 = in_r3;
        }
        else if (uVar6 == 0) {
          if ((in_r2 == 0 && in_stack_00000000 == 0) &&
              (in_r3 == 0 && (in_stack_00000004 & 0xffff) == 0)) {
            in_r2 = 0;
            local_284 = 0;
            iVar10 = 0;
          }
          else {
            uVar18 = 0;
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???]
                       Unresolved local var: bool is_shl@[???] */
            local_270[0xf] = 0;
            local_270[0xe] = 0;
            local_270[0xd] = 0;
            local_270[0xc] = 0;
            uVar9 = LZCOUNT(in_stack_00000000 << 0x10 | in_r3 >> 0x10) + 0x20;
            uVar6 = in_stack_00000004 << 0x10 | in_stack_00000000 >> 0x10;
            if (uVar6 != 0) {
              uVar9 = LZCOUNT(uVar6);
            }
            uVar6 = in_r3 << 0x10 | in_r2 >> 0x10;
            iVar10 = LZCOUNT(in_r2 << 0x10) + 0x20;
            if (uVar6 != 0) {
              iVar10 = LZCOUNT(uVar6);
            }
            if ((in_r3 | in_stack_00000000) >> 0x10 == 0 &&
                ((in_stack_00000000 | in_stack_00000004) & 0xffff) == 0) {
              uVar9 = iVar10 + 0x40;
            }
            uVar13 = uVar9 + 1 & 0x1f;
            iVar10 = -(uVar9 + 1 >> 3 & 0xc);
            uVar14 = *(uint *)((int)local_270 + iVar10 + 0x40);
            uVar17 = *(uint *)((int)local_270 + iVar10 + 0x44);
            uVar12 = *(uint *)((int)local_270 + iVar10 + 0x48);
            local_284 = 0;
            bVar19 = (uVar9 & 0x7f) < 0x6f;
            in_r2 = 0;
            uVar6 = uVar13 ^ 0x1f;
            if (bVar19) {
              in_r2 = uVar14 << uVar13;
            }
            if (bVar19) {
              local_284 = uVar17 << uVar13 | (uVar14 >> 1) >> uVar6;
            }
            in_stack_00000000 = 0;
            if (bVar19) {
              in_stack_00000000 = uVar12 << uVar13 | (uVar17 >> 1) >> uVar6;
            }
            if (bVar19) {
              uVar18 = *(int *)((int)local_270 + iVar10 + 0x4c) << uVar13 | (uVar12 >> 1) >> uVar6;
            }
            iVar10 = -0x3ffe - uVar9;
            in_stack_00000004 = in_stack_00000004 & 0x80000000 | uVar18 & 0xffff | 0x3ffe0000;
          }
        }
        else {
          uVar6 = in_stack_00000004 >> 0x10;
          in_stack_00000004 = in_stack_00000004 & 0x8000ffff | 0x3ffe0000;
          iVar10 = (uVar6 & 0x7fff) - 0x3ffe;
          local_284 = in_r3;
        }
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u128 v@[???]
                       Unresolved local var: u112 m@[???]
                       Unresolved local var: u15 e@[???] */
        uVar6 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
        if (uVar6 == 0x7fff) {
          if ((in_stack_00000008 == 0 && in_stack_00000010 == 0) &&
              (in_stack_0000000c == 0 && (in_stack_00000014 & 0xffff) == 0)) {
            in_stack_00000008 = 0;
            in_stack_0000000c = 0;
          }
          iVar15 = 0;
          local_2ac = in_stack_00000008;
          local_294 = in_stack_0000000c;
        }
        else if (uVar6 == 0) {
          if ((in_stack_00000008 == 0 && in_stack_00000010 == 0) &&
              (in_stack_0000000c == 0 && (in_stack_00000014 & 0xffff) == 0)) {
            local_2ac = 0;
            iVar15 = 0;
            local_294 = 0;
          }
          else {
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???] */
            iVar15 = LZCOUNT(in_stack_00000008 << 0x10) + 0x20;
            uVar9 = LZCOUNT(in_stack_00000010 << 0x10 | in_stack_0000000c >> 0x10) + 0x20;
            uVar6 = in_stack_00000014 << 0x10 | in_stack_00000010 >> 0x10;
                    /* Unresolved local var: bool is_shl@[???] */
            if (uVar6 != 0) {
              uVar9 = LZCOUNT(uVar6);
            }
            uVar6 = in_stack_0000000c << 0x10 | in_stack_00000008 >> 0x10;
            if (uVar6 != 0) {
              iVar15 = LZCOUNT(uVar6);
            }
            if ((in_stack_0000000c | in_stack_00000010) >> 0x10 == 0 &&
                ((in_stack_00000010 | in_stack_00000014) & 0xffff) == 0) {
              uVar9 = iVar15 + 0x40;
            }
            uVar14 = 0;
            local_270[7] = 0;
            local_270[6] = 0;
            local_270[5] = 0;
            uVar13 = uVar9 + 1 & 0x1f;
            local_270[4] = 0;
            iVar15 = -(uVar9 + 1 >> 3 & 0xc);
            uVar12 = *(uint *)((int)local_270 + iVar15 + 0x20);
            uVar18 = *(uint *)((int)local_270 + iVar15 + 0x24);
            uVar6 = *(uint *)((int)local_270 + iVar15 + 0x28);
            bVar19 = (uVar9 & 0x7f) < 0x6f;
            local_2ac = 0;
            if (bVar19) {
              local_2ac = uVar12 << uVar13;
            }
            uVar17 = uVar13 ^ 0x1f;
            local_294 = 0;
            if (bVar19) {
              local_294 = uVar18 << uVar13 | (uVar12 >> 1) >> uVar17;
            }
            local_29c = 0;
            if (bVar19) {
              local_29c = uVar6 << uVar13 | (uVar18 >> 1) >> uVar17;
            }
            if (bVar19) {
              uVar14 = *(int *)((int)local_270 + iVar15 + 0x2c) << uVar13 | (uVar6 >> 1) >> uVar17;
            }
            iVar15 = -0x3ffe - uVar9;
            local_298 = in_stack_00000014 & 0x80000000 | uVar14 & 0xffff | 0x3ffe0000;
          }
        }
        else {
          local_298 = in_stack_00000014 & 0x8000ffff | 0x3ffe0000;
          iVar15 = (in_stack_00000014 >> 0x10 & 0x7fff) - 0x3ffe;
          local_2ac = in_stack_00000008;
        }
                    /* Unresolved local var: math.frexp.Frexp(f128) result@[???]
                       Unresolved local var: u128 v@[???]
                       Unresolved local var: u112 m@[???]
                       Unresolved local var: u15 e@[???] */
        uVar6 = (uVar3 & 0x7fffffff) >> 0x10;
        if (uVar6 == 0x7fff) {
          iVar16 = 0;
          if ((uVar5 == 0 && uVar4 == 0) && (local_2a0 == 0 && (uVar3 & 0xffff) == 0)) {
            uVar5 = 0;
            local_2a0 = 0;
          }
        }
        else if (uVar6 == 0) {
          if ((uVar5 == 0 && uVar4 == 0) && (local_2a0 == 0 && (uVar3 & 0xffff) == 0)) {
            uVar5 = 0;
            local_2a0 = 0;
            iVar16 = 0;
          }
          else {
            uVar9 = 0;
                    /* Unresolved local var: u7 offset@[???]
                       Unresolved local var: u7 shift@[???]
                       Unresolved local var: bool is_shl@[???] */
            local_270[0] = uVar5;
            local_270[1] = local_2a0;
            local_270[2] = uVar4;
            local_270[3] = uVar3;
            uVar18 = LZCOUNT(uVar4 << 0x10 | local_2a0 >> 0x10) + 0x20;
            uVar6 = uVar3 << 0x10 | uVar4 >> 0x10;
            if (uVar6 != 0) {
              uVar18 = LZCOUNT(uVar6);
            }
            iVar16 = LZCOUNT(uVar5 << 0x10) + 0x20;
            uVar5 = local_2a0 << 0x10 | uVar5 >> 0x10;
            if (uVar5 != 0) {
              iVar16 = LZCOUNT(uVar5);
            }
            if ((local_2a0 | uVar4) >> 0x10 == 0 && ((uVar4 | uVar3) & 0xffff) == 0) {
              uVar18 = iVar16 + 0x40;
            }
            iVar16 = -(uVar18 + 1 >> 3 & 0xc);
            uVar12 = *(uint *)((int)local_270 + iVar16 + 4);
            uVar14 = *(uint *)((int)local_270 + iVar16 + 8);
            uVar6 = uVar18 + 1 & 0x1f;
            bVar19 = (uVar18 & 0x7f) < 0x6f;
            uVar5 = 0;
            uVar13 = uVar6 ^ 0x1f;
            if (bVar19) {
              uVar5 = *(uint *)((int)local_270 + iVar16) << uVar6;
            }
            local_2a0 = 0;
            if (bVar19) {
              local_2a0 = uVar12 << uVar6 | (*(uint *)((int)local_270 + iVar16) >> 1) >> uVar13;
            }
            uVar4 = 0;
            if (bVar19) {
              uVar4 = uVar14 << uVar6 | (uVar12 >> 1) >> uVar13;
            }
            if (bVar19) {
              uVar9 = *(int *)((int)local_270 + iVar16 + 0xc) << uVar6 | (uVar14 >> 1) >> uVar13;
            }
            iVar16 = -0x3ffe - uVar18;
            uVar3 = uVar3 & 0x80000000 | uVar9 & 0xffff | 0x3ffe0000;
          }
        }
        else {
          uVar6 = uVar3 >> 0x10;
          uVar3 = uVar3 & 0x8000ffff | 0x3ffe0000;
          iVar16 = (uVar6 & 0x7fff) - 0x3ffe;
        }
        if ((iVar15 + iVar10) - iVar16 < 0xe3) {
          local_1ec = local_2a0;
          local_1f0 = uVar5;
          local_1e8 = uVar4;
          local_1e4 = uVar3;
          ldexp__func_48(z,(i32)&local_1e0);
          local_2b0 = local_1e0;
          local_2b8 = local_1dc;
          local_2b4 = local_1d8;
          local_290 = local_1d4;
        }
        else {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
          local_290 = uVar3 & 0x80000000 | 0x10000;
          local_2b4 = 0;
          local_2b0 = 0;
          local_2b8 = 0;
        }
        b_01.lo._4_4_ = in_stack_00000004;
        b_01.lo._0_4_ = in_stack_00000000;
        b_01.hi._0_4_ = 0;
        b_01.hi._4_4_ = 0x800000;
        a_01.lo._4_4_ = 0x800000;
        a_01.lo._0_4_ = local_f0;
        a_01.hi._4_4_ = local_284;
        a_01.hi._0_4_ = in_r2;
                    /* Unresolved local var: compiler_rt.fma.dd128 ret@[???]
                       Unresolved local var: f128 p@[???]
                       Unresolved local var: f128 la@[???]
                       Unresolved local var: f128 lb@[???]
                       Unresolved local var: f128 q@[???] */
        __multf3(a_01,b_01);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        local_90 = CONCAT44(local_284,in_r2);
        local_88 = CONCAT44(in_stack_00000004,in_stack_00000000);
        local_78 = CONCAT44(uStack_e4,uStack_e8) ^ 0x8000000000000000;
        add_f128(z,(f128)in_q1);
        add_f128(z,(f128)in_q1);
        uVar17 = local_64;
        uVar12 = local_68;
        uVar1 = CONCAT44(uStack_6c,local_70);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        local_90 = CONCAT44(local_284,in_r2);
        local_88 = CONCAT44(in_stack_00000004,in_stack_00000000);
        local_78 = CONCAT44(local_64,local_68) ^ 0x8000000000000000;
        add_f128(z,(f128)in_q1);
        uVar2 = local_64;
        uVar13 = local_68;
        uVar6 = uStack_6c;
        uVar3 = local_70;
        b_02.lo._4_4_ = local_298;
        b_02.lo._0_4_ = local_29c;
        b_02.hi._0_4_ = 0;
        b_02.hi._4_4_ = 0x800000;
        a_02.hi._4_4_ = local_294;
        a_02.hi._0_4_ = local_2ac;
        a_02.lo = ZEXT48(local_e0);
        __multf3(a_02,b_02);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        local_88 = CONCAT44(local_298,local_29c);
        local_90 = CONCAT44(local_294,local_2ac);
        local_78 = CONCAT44(uStack_d4,uStack_d8) ^ 0x8000000000000000;
        add_f128(z,(f128)in_q1);
        add_f128(z,(f128)in_q1);
        uVar14 = local_68;
        uVar9 = uStack_6c;
        uVar4 = local_70;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        local_88 = CONCAT44(local_298,local_29c);
        local_90 = CONCAT44(local_294,local_2ac);
        local_78 = CONCAT44(local_64,local_68) ^ 0x8000000000000000;
        add_f128(z,(f128)in_q1);
        uVar18 = uStack_6c;
        uVar5 = local_70;
        a_03.lo._0_4_ = local_d0;
        b_03.lo._4_4_ = uVar17;
        b_03.lo._0_4_ = uVar12;
        b_03.hi._0_4_ = uVar4;
        b_03.hi._4_4_ = uVar9;
        a_03.lo._4_4_ = uVar14;
        a_03.hi = uVar1;
        __multf3(a_03,b_03);
        b_04.lo._4_4_ = uVar17;
        b_04.lo._0_4_ = uVar12;
        b_04.hi._0_4_ = uVar5;
        b_04.hi._4_4_ = uVar18;
        a_04.lo._4_4_ = a_03.lo._4_4_;
        a_04.lo._0_4_ = local_c0;
        a_04.hi = uVar1;
        __multf3(a_04,b_04);
        b_05.lo._4_4_ = uVar2;
        b_05.lo._0_4_ = uVar13;
        b_05.hi._0_4_ = uVar4;
        b_05.hi._4_4_ = uVar9;
        a_05.lo._4_4_ = a_04.lo._4_4_;
        a_05.lo._0_4_ = &local_b0;
        a_05.hi._4_4_ = uVar6;
        a_05.hi._0_4_ = uVar3;
        __multf3(a_05,b_05);
        local_80 = local_b0;
        local_78 = uStack_a8;
        add_f128(z,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        add_f128(z,(f128)in_q1);
        uVar9 = local_64;
        uVar4 = local_68;
        a_07.hi._4_4_ = uStack_6c;
        a_07.hi._0_4_ = local_70;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        local_78 = CONCAT44(local_64,local_68) ^ 0x8000000000000000;
        add_f128(z,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        add_f128(z,(f128)in_q1);
        b_06.lo._4_4_ = uVar2;
        b_06.lo._0_4_ = uVar13;
        b_06.hi._0_4_ = uVar5;
        b_06.hi._4_4_ = uVar18;
        a_06.lo._4_4_ = extraout_r1;
        a_06.lo._0_4_ = local_a0;
        a_06.hi._4_4_ = uVar6;
        a_06.hi._0_4_ = uVar3;
        __multf3(a_06,b_06);
        add_f128(z,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        local_1b4 = local_290;
        local_1b8 = local_2b4;
        local_1bc = local_2b8;
        local_1c0 = local_2b0;
        dd_add128(z,(f128)in_q1);
        a_09.hi._4_4_ = local_1ac;
        a_09.hi._0_4_ = local_1b0;
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
        uVar3 = uStack_1a4 & 0x7fffffff;
        if (uVar3 < 0x7fff0000 ||
            0x7fff0000 - uVar3 <
            (uint)((uint)-iStack_1a8 < (uint)((uint)-local_1ac < (uint)(local_1b0 == 0)))) {
          if ((local_1b0 == 0 && iStack_1a8 == 0) && (local_1ac == 0 && uVar3 == 0)) {
            piVar7 = (int *)&__anon_1006648208;
          }
          else {
            piVar7 = (int *)&__anon_1006648211;
            if ((int)uStack_1a4 < 0) {
              piVar7 = (int *)&__anon_1006648210;
            }
          }
        }
        else {
          piVar7 = (int *)&__anon_1006648206;
        }
        if (((piVar7[1] & 1U) == 0) || (*piVar7 != 0)) {
          local_148 = local_68;
          local_150 = local_70;
          local_144 = local_64;
          local_14c = uStack_6c;
          add_adjusted128(z,(f128)in_q1);
          iVar8 = ilogb__func_47();
          if (iVar8 + iVar15 + iVar10 < -0x3ffe) {
            local_10c = local_1ac;
            iStack_108 = iStack_1a8;
            uStack_104 = uStack_1a4;
            scale = auStack_100;
            local_110 = local_1b0;
            add_and_denorm128(z,(f128)in_q1,(i32)scale);
          }
          else {
            b_09.lo._4_4_ = uStack_1a4;
            b_09.lo._0_4_ = iStack_1a8;
            b_09.hi._0_4_ = local_140;
            b_09.hi._4_4_ = uStack_13c;
            a_09.lo._4_4_ = uStack_13c;
            a_09.lo._0_4_ = auStack_130;
            __addtf3(a_09,b_09);
            scale = auStack_120;
            ldexp__func_48(z,(i32)scale);
          }
        }
        else {
          a_07.lo._0_4_ = &local_190;
          b_07.lo._4_4_ = uVar9;
          b_07.lo._0_4_ = uVar4;
          b_07.hi._0_4_ = local_2b0;
          b_07.hi._4_4_ = local_2b8;
          a_07.lo._4_4_ = uVar9;
          __addtf3(a_07,b_07);
          local_174 = local_64;
          local_178 = local_68;
          local_17c = uStack_6c;
          local_180 = local_70;
          ldexp__func_48(z,(i32)&local_170);
          scale = local_160;
          b_08.lo._4_4_ = local_184;
          b_08.lo._0_4_ = local_188;
          b_08.hi._0_4_ = local_170;
          b_08.hi._4_4_ = uStack_16c;
          a_08.lo._4_4_ = uStack_16c;
          a_08.lo._0_4_ = scale;
          a_08.hi = local_190;
          __addtf3(a_08,b_08);
        }
        uVar3 = scale[1];
        uVar4 = scale[2];
        uVar5 = scale[3];
        *in_r0 = *scale;
        in_r0[1] = uVar3;
        in_r0[2] = uVar4;
        in_r0[3] = uVar5;
        return;
      }
    }
    puVar11 = auStack_210;
  }
  else {
    puVar11 = local_220;
    uVar5 = in_stack_00000008;
  }
  b.lo._4_4_ = in_stack_00000004;
  b.lo._0_4_ = in_stack_00000000;
  b.hi._0_4_ = in_stack_00000008;
  b.hi._4_4_ = in_stack_0000000c;
  a.lo._4_4_ = uVar5;
  a.lo._0_4_ = puVar11;
  a.hi._4_4_ = in_r3;
  a.hi._0_4_ = in_r2;
  __multf3(a,b);
  local_90 = *puVar11;
  local_88 = puVar11[1];
  local_80 = *(undefined8 *)in_stack_00000018;
  local_78 = *(ulonglong *)(in_stack_00000018 + 2);
  add_f128(z,(f128)in_q1);
LAB_00041c1c:
  *in_r0 = local_70;
  in_r0[1] = uStack_6c;
  in_r0[2] = local_68;
  in_r0[3] = local_64;
  return;
}

