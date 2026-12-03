
void log10_f128(f128 x)

{
  int iVar1;
  ulonglong uVar2;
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
  compiler_rt_f128__struct_0_Abi__struct_1 b_10;
  compiler_rt_f128__struct_0_Abi__struct_1 b_11;
  compiler_rt_f128__struct_0_Abi__struct_1 b_12;
  compiler_rt_f128__struct_0_Abi__struct_1 b_13;
  compiler_rt_f128__struct_0_Abi__struct_1 b_14;
  compiler_rt_f128__struct_0_Abi__struct_1 b_15;
  compiler_rt_f128__struct_0_Abi__struct_1 b_16;
  compiler_rt_f128__struct_0_Abi__struct_1 b_17;
  compiler_rt_f128__struct_0_Abi__struct_1 b_18;
  compiler_rt_f128__struct_0_Abi__struct_1 b_19;
  compiler_rt_f128__struct_0_Abi__struct_1 b_20;
  compiler_rt_f128__struct_0_Abi__struct_1 b_21;
  compiler_rt_f128__struct_0_Abi__struct_1 b_22;
  compiler_rt_f128__struct_0_Abi__struct_1 b_23;
  compiler_rt_f128__struct_0_Abi__struct_1 b_24;
  compiler_rt_f128__struct_0_Abi__struct_1 b_25;
  compiler_rt_f128__struct_0_Abi__struct_1 b_26;
  compiler_rt_f128__struct_0_Abi__struct_1 b_27;
  compiler_rt_f128__struct_0_Abi__struct_1 b_28;
  bool bVar3;
  uint *in_r0;
  uint uVar4;
  uint *puVar5;
  int iVar6;
  uint *in_r1;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar7;
  int *piVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  bool bVar19;
  undefined1 in_q1 [16];
  double dVar20;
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
  compiler_rt_f128__struct_0_Abi__struct_1 a_17;
  compiler_rt_f128__struct_0_Abi__struct_1 a_18;
  compiler_rt_f128__struct_0_Abi__struct_1 a_19;
  compiler_rt_f128__struct_0_Abi__struct_1 a_20;
  compiler_rt_f128__struct_0_Abi__struct_1 a_21;
  compiler_rt_f128__struct_0_Abi__struct_1 a_22;
  compiler_rt_f128__struct_0_Abi__struct_1 a_23;
  compiler_rt_f128__struct_0_Abi__struct_1 a_24;
  compiler_rt_f128__struct_0_Abi__struct_1 a_25;
  compiler_rt_f128__struct_0_Abi__struct_1 a_26;
  compiler_rt_f128__struct_0_Abi__struct_1 a_27;
  uint local_3c0 [7];
  uint local_3a4;
  undefined4 local_3a0;
  undefined4 local_39c;
  undefined4 local_398;
  undefined4 local_394;
  undefined4 local_390;
  undefined4 local_38c;
  undefined4 local_388;
  undefined4 local_384;
  uint auStack_380 [15];
  uint local_344;
  undefined4 local_340;
  undefined4 local_33c;
  undefined4 local_338;
  undefined4 local_334;
  undefined4 local_330;
  undefined4 local_32c;
  undefined4 local_328;
  undefined4 local_324;
  uint auStack_320 [13];
  uint local_2ec;
  uint local_2e8;
  uint local_2e4;
  undefined4 local_2e0;
  undefined4 local_2dc;
  undefined4 local_2d8;
  undefined4 local_2d4;
  undefined4 local_2d0;
  undefined4 local_2cc;
  undefined4 local_2c8;
  undefined4 local_2c4;
  uint auStack_2c0 [9];
  uint local_29c [12];
  uint local_26c;
  uint local_268;
  uint local_264;
  undefined4 local_260;
  undefined4 local_25c;
  undefined4 local_258;
  undefined4 local_254;
  undefined4 local_250;
  undefined4 local_24c;
  undefined4 local_248;
  undefined4 local_244;
  uint auStack_240 [7];
  uint uStack_224;
  undefined4 uStack_220;
  undefined4 local_21c;
  undefined4 local_218;
  undefined4 local_214;
  undefined4 local_210;
  undefined4 local_20c;
  undefined4 local_208;
  undefined4 local_204;
  uint local_200 [7];
  undefined4 uStack_1e4;
  undefined4 local_1e0;
  undefined4 uStack_1dc;
  u64 local_1d0;
  undefined4 local_1c8;
  undefined4 local_1c4;
  int local_1c0;
  uint uStack_1bc;
  uint uStack_1b8;
  uint local_1b4;
  int local_1b0;
  uint local_1ac;
  uint local_1a8;
  uint local_1a4;
  undefined4 local_1a0;
  undefined4 local_19c;
  undefined4 local_198;
  undefined4 local_194;
  undefined8 local_190;
  undefined8 uStack_188;
  undefined8 local_180;
  undefined8 uStack_178;
  undefined8 local_170;
  undefined8 uStack_168;
  uint local_160;
  uint uStack_15c;
  uint uStack_158;
  uint uStack_154;
  uint local_150;
  uint uStack_14c;
  uint uStack_148;
  uint uStack_144;
  undefined4 local_140;
  undefined4 local_13c;
  undefined4 local_138;
  undefined4 local_134;
  int local_130;
  uint local_12c;
  uint local_128;
  uint local_124;
  undefined8 local_120;
  undefined8 uStack_118;
  undefined8 local_110;
  undefined8 uStack_108;
  uint local_100;
  uint uStack_fc;
  uint uStack_f8;
  uint uStack_f4;
  uint local_f0;
  uint uStack_ec;
  uint local_e8;
  uint local_e4;
  u64 local_e0;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  ulonglong local_98;
  undefined8 local_90;
  undefined8 local_88;
  uint local_80;
  uint uStack_7c;
  uint local_78;
  uint local_74;
  
  uVar4 = in_r1[3];
  uVar14 = in_r1[2];
  local_98 = *(ulonglong *)(in_r1 + 2);
  uVar17 = uVar4 & 0x7fffffff;
  uVar12 = *in_r1;
  uVar16 = in_r1[1];
  local_a0 = *(u64 *)in_r1;
  if ((~uVar4 & 0x7fff0000) == 0) {
    if (uVar17 < 0x7fff0000 ||
        0x7fff0000 - uVar17 < (uint)(-uVar14 < (uint)(-uVar16 < (uint)(uVar12 == 0)))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???] */
      if (uVar17 < 0x7fff0000 ||
          0x7fff0000 - uVar17 < (uint)(-uVar14 < (uint)(-uVar16 < (uint)(uVar12 == 0)))) {
        if ((int)uVar4 < 0x7fff0000) {
          piVar8 = (int *)(DAT_0003c470 + 0x3b618);
        }
        else {
          piVar8 = (int *)(DAT_0003c6ac + 0x3b7ec);
          if ((uVar12 == 0 && uVar14 == 0) && (uVar16 == 0 && uVar4 == 0x7fff0000)) {
            piVar8 = (int *)(DAT_0003c6a8 + 0x3b7e8);
          }
        }
      }
      else {
        piVar8 = (int *)(DAT_0003c1d0 + 0x3b2f0);
      }
      if (((piVar8[1] & 1U) != 0) && (*piVar8 == 0)) {
        uVar12 = *in_r1;
        uVar4 = in_r1[1];
        uVar14 = in_r1[2];
        uVar16 = in_r1[3];
        goto LAB_0003b80c;
      }
      goto LAB_0003b304;
    }
LAB_0003b5f4:
    puVar5 = (uint *)(DAT_0003c46c + 0x3b600);
LAB_0003b5fc:
    uVar12 = *puVar5;
    uVar4 = puVar5[1];
    uVar14 = puVar5[2];
    uVar16 = puVar5[3];
LAB_0003b80c:
    *in_r0 = uVar12;
    in_r0[1] = uVar4;
                    /* Unresolved local var: f128 y@[???] */
    in_r0[2] = uVar14;
    in_r0[3] = uVar16;
    return;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  if (uVar17 < 0x7fff0000 ||
      0x7fff0000 - uVar17 < (uint)(-uVar14 < (uint)(-uVar16 < (uint)(uVar12 == 0)))) {
LAB_0003b304:
    if (((int)uVar4 < 0) || ((uVar12 == 0 && uVar14 == 0) && (uVar16 == 0 && uVar17 == 0))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if ((int)uVar4 < 0 && ((uVar12 != 0 || uVar14 != 0) || (uVar16 != 0 || uVar17 != 0)))
      goto LAB_0003b5f4;
      puVar5 = (uint *)(DAT_0003c468 + 0x3b5f4);
      goto LAB_0003b5fc;
    }
  }
  local_200[4] = 0;
  local_200[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  local_200[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  uStack_1e4 = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  bVar19 = 0x3ce5e31f < uVar16 || CARRY4(uVar16 + 0xc31a1ce0,(uint)(0xe0609358 < uVar12));
  uVar9 = uVar16 + 0xc31a1ce0 + (uint)(0xe0609358 < uVar12);
  uVar11 = uVar14 + 0x40438fd5 + (uint)bVar19;
  uVar7 = uVar4 + 0xc0011f05 +
          (uint)(0xbfbc702a < uVar14 || CARRY4(uVar14 + 0x40438fd5,(uint)bVar19));
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 aInt@[???] */
  if ((0x7fff0000 < uVar17 ||
       uVar17 + 0x80010000 < (uint)(uVar14 != 0 || uVar14 < (uVar16 != 0 || uVar16 < (uVar12 != 0)))
      ) || (0x2f86 < uVar7 &&
            (uint)(uVar11 < 0xf5bb6324 ||
                  0xf5bb6324 - uVar11 <
                  (uint)(uVar9 < 0x9aefce80 ||
                        0x9aefce80 - uVar9 < (uint)(uVar12 + 0x1f9f6ca7 < 0x39819271))) <=
            0x2f87 - uVar7)) {
                    /* Unresolved local var: f128 F0@[???]
                       Unresolved local var: f128 F@[???]
                       Unresolved local var: math.frexp.Frexp(f128) ym@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: i32 m@[???]
                       Unresolved local var: usize j0@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: f128 f@[???]
                       Unresolved local var: f128 u@[???]
                       Unresolved local var: f128 v@[???]
                       Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p9@[???]
                       Unresolved local var: f128 p7@[???]
                       Unresolved local var: f128 p5@[???]
                       Unresolved local var: f128 p3@[???]
                       Unresolved local var: f128 xm@[???]
                       Unresolved local var: i32 uexp@[???]
                       Unresolved local var: i32 exp@[???]
                       Unresolved local var: f128 frac@[???] */
    if (uVar4 >> 0x10 == 0) {
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: f128 frac@[???]
                       Unresolved local var: i32 exp@[???] */
      local_204 = 0;
      local_208 = 0;
      iVar13 = LZCOUNT(uVar12) + 0x20;
      local_20c = 0;
      local_210 = 0;
      iVar10 = LZCOUNT(uVar14) + 0x20;
      local_200[3] = uVar4;
      if (uVar4 != 0) {
        iVar10 = LZCOUNT(uVar4);
      }
      if (uVar16 != 0) {
        iVar13 = LZCOUNT(uVar16);
      }
      if (uVar14 == 0 && uVar4 == 0) {
        iVar10 = iVar13 + 0x40;
      }
      uVar17 = iVar10 + 0x71;
      local_200[0] = uVar12;
      local_200[1] = uVar16;
      local_200[2] = uVar14;
      iVar10 = -(uVar17 >> 3 & 0xc);
      uVar12 = *(uint *)((int)local_29c + iVar10 + 0x9c);
      uVar9 = *(uint *)((int)local_29c + iVar10 + 0xa0);
      uVar7 = *(uint *)((int)local_29c + iVar10 + 0xa4);
      uVar14 = uVar17 & 0x1f;
      uVar11 = uVar14 ^ 0x1f;
      uVar16 = uVar9 << uVar14 | (uVar12 >> 1) >> uVar11;
      uVar4 = *(int *)((int)local_29c + iVar10 + 0xa8) << uVar14 | (uVar7 >> 1) >> uVar11;
      uVar12 = uVar12 << uVar14;
      uVar14 = uVar7 << uVar14 | (uVar9 >> 1) >> uVar11;
      iVar10 = -0x3ffe - (uVar17 & 0x7f);
    }
    else {
      iVar10 = (uVar4 >> 0x10) - 0x3fff;
      uVar4 = uVar4 & 0xffff;
    }
    round_f128();
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_160 = local_80;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 result@[???] */
    uStack_15c = uStack_7c;
    uStack_158 = local_78;
    uStack_154 = local_74;
    uVar7 = (local_74 & 0x7fffffff) >> 0x10;
    uVar17 = 0;
                    /* Unresolved local var: u128 mantissa_mask@[???] */
    if (((-1 < (int)local_74) && (0x3ffe < uVar7)) &&
       (uVar17 = 0xffffffff, 0xffffffdf < uVar7 - 0x401f)) {
      auStack_240[5] = uStack_7c;
      auStack_240[6] = local_78;
      uStack_224 = local_74 & 0xffff | 0x10000;
      uStack_220 = 0;
      uVar17 = 0x6f - (local_74 >> 0x10);
      local_214 = 0;
      local_218 = 0;
      local_21c = 0;
      auStack_240[4] = local_80;
      uVar7 = (uVar17 & 0x7f) >> 5;
      uVar17 = uVar17 & 0x1f;
      uVar17 = local_29c[uVar7 + 0x1b] >> uVar17 | (local_29c[uVar7 + 0x1c] << 1) << (uVar17 ^ 0x1f)
      ;
    }
    ldexp__func_48(x,(i32)&local_150);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_98 = CONCAT44(uVar4,uVar14) | 0x3fff000000000000;
    local_a0 = CONCAT44(uVar16,uVar12);
    local_90 = CONCAT44(uStack_14c ^ DAT_0003b680._4_4_,local_150 ^ (uint)DAT_0003b680);
    local_88 = CONCAT44(uStack_144 ^ DAT_0003b688._4_4_,uStack_148 ^ (uint)DAT_0003b688);
    add_f128(x,(f128)in_q1);
    add_f128(x,(f128)in_q1);
    uVar18 = local_74;
    uVar11 = local_78;
    uVar9 = uStack_7c;
    uVar7 = local_80;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_98 = CONCAT44(uVar4,uVar14) | 0x3fff000000000000;
    local_a0 = CONCAT44(uVar16,uVar12);
    add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    a_03.lo._0_4_ = &local_140;
    b_04.lo._4_4_ = uVar18;
    b_04.lo._0_4_ = uVar11;
    b_04.hi._0_4_ = local_80;
    b_04.hi._4_4_ = uStack_7c;
    a_03.lo._4_4_ = uStack_7c;
    a_03.hi._4_4_ = uVar9;
    a_03.hi._0_4_ = uVar7;
    __divtf3(a_03,b_04);
    a_04.hi._4_4_ = local_13c;
    a_04.hi._0_4_ = local_140;
    a_04.lo._0_4_ = &local_130;
    b_05.lo._4_4_ = local_134;
    b_05.lo._0_4_ = local_138;
    b_05.hi._0_4_ = local_140;
    b_05.hi._4_4_ = local_13c;
    a_04.lo._4_4_ = local_134;
    __multf3(a_04,b_05);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
    uVar12 = local_124 & 0x7fffffff;
    a_15.hi._4_4_ = local_12c;
    a_15.hi._0_4_ = local_130;
    a_14.hi._4_4_ = local_12c;
    a_14.hi._0_4_ = local_130;
    a_13.hi._4_4_ = local_12c;
    a_13.hi._0_4_ = local_130;
    if (uVar12 + 0xc3ff0000 < uVar12 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
      uVar4 = local_12c >> 0x1c | local_128 << 4;
      uVar14 = local_124 << 4 | local_128 >> 0x1c;
      uVar12 = local_12c & 0xfffffff;
      if (uVar12 < 0x8000000 || 0x8000000 - uVar12 < (uint)(local_130 == 0)) {
        uVar14 = uVar14 + 0x40000000;
        if (local_130 == 0 && uVar12 == 0x8000000) {
          uVar12 = local_12c >> 0x1c & 1;
          bVar19 = CARRY4(uVar4,uVar12);
          uVar4 = uVar4 + uVar12;
          uVar14 = uVar14 + bVar19;
        }
      }
      else {
        bVar19 = 0xfffffffe < uVar4;
        uVar4 = uVar4 + 1;
        uVar14 = uVar14 + 0x40000000 + (uint)bVar19;
      }
    }
    else if (uVar12 < 0x7fff0000 ||
             0x7fff0000 - uVar12 < (uint)(-local_128 < (uint)(-local_12c < (uint)(local_130 == 0))))
    {
      if (uVar12 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar16 = 0x3c01 - (uVar12 >> 0x10);
        uVar4 = 0;
        uVar14 = 0;
        if (uVar16 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
          uVar12 = (uVar12 >> 0x10) - 1;
          local_244 = 0;
          auStack_240[0] = local_130;
          auStack_240[1] = local_12c;
          auStack_240[2] = local_128;
          auStack_240[3] = local_124 & 0xffff | 0x10000;
          local_248 = 0;
          uVar4 = uVar12 & 0x1f;
          local_24c = 0;
          local_250 = 0;
          iVar13 = -(uVar12 >> 3 & 0xc);
          local_29c[0xb] = local_130;
          uVar14 = *(uint *)((int)local_29c + iVar13 + 0x60);
          local_254 = 0;
          local_258 = 0;
          local_25c = 0;
          local_260 = 0;
          uVar12 = *(uint *)((int)local_29c + iVar13 + 100) |
                   *(uint *)((int)local_29c + iVar13 + 0x5c);
          local_264 = auStack_240[3];
          local_26c = local_12c;
          local_268 = local_128;
          uVar9 = (uVar16 & 0x7f) >> 5;
          uVar16 = uVar16 & 0x1f;
          bVar19 = (uVar12 | uVar14 | *(uint *)((int)local_29c + iVar13 + 0x68)) << uVar4 != 0;
          bVar3 = ((uVar14 | uVar12) >> 1) >> (uVar4 ^ 0x1f) != 0;
          uVar12 = uVar16 ^ 0x1f;
          iVar13 = (local_29c[uVar9 + 0xc] << 1) << uVar12;
          uVar14 = local_29c[uVar9 + 0xd] >> uVar16 | (local_29c[uVar9 + 0xe] << 1) << uVar12;
          uVar7 = local_29c[uVar9 + 0xc] >> uVar16 | (local_29c[uVar9 + 0xd] << 1) << uVar12;
          uVar12 = uVar7 >> 0x1c;
          uVar7 = uVar7 & 0xfffffff;
          uVar4 = uVar12 | uVar14 << 4;
          uVar14 = (local_29c[uVar9 + 0xe] >> uVar16) << 4 | uVar14 >> 0x1c;
          if (uVar7 < 0x8000001 &&
              (uint)((local_29c[uVar9 + 0xb] >> uVar16 != 0 || iVar13 != 0) || (bVar19 || bVar3)) <=
              uVar7 + 0xf8000000) {
            if (((local_29c[uVar9 + 0xb] >> uVar16 != 0 || iVar13 != 0) || (bVar19 || bVar3)) ||
                uVar7 != 0x8000000) goto LAB_0003c428;
            uVar12 = uVar12 & 1;
            bVar19 = CARRY4(uVar12,uVar4);
            uVar4 = uVar12 + uVar4;
          }
          else {
            bVar19 = 0xfffffffe < uVar4;
            uVar4 = uVar4 + 1;
          }
          uVar14 = uVar14 + bVar19;
        }
      }
      else {
        uVar4 = 0;
        uVar14 = 0x7ff00000;
      }
    }
    else {
      uVar4 = local_12c >> 0x1c | local_128 << 4;
      uVar14 = (local_124 & 0x7fff) << 4 | local_128 >> 0x1c | 0x7ff80000;
    }
LAB_0003c428:
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
    dVar20 = DAT_0003c198 + (double)CONCAT44(uVar14 | local_124 & 0x80000000,uVar4) * DAT_0003c190;
    iVar13 = SUB84(dVar20,0);
    uVar12 = (uint)((ulonglong)dVar20 >> 0x20) & 0x7fffffff;
    if ((uVar12 - 0x100000 < 0x7fe00000) || (0x7fefffff < uVar12)) {
      uVar2 = (longlong)dVar20 << 0x1c;
      iVar13 = 0;
    }
    else if (iVar13 == 0 && ((ulonglong)dVar20 & 0x7fffffff00000000) == 0) {
      iVar13 = 0;
      uVar2 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      local_29c[10] = 0;
      local_29c[9] = 0;
      local_29c[6] = 0;
      local_29c[5] = 0;
      local_29c[4] = 0;
      local_29c[3] = 0;
      iVar6 = LZCOUNT(iVar13) + 0x20;
      local_29c[8] = uVar12;
      if (((ulonglong)dVar20 & 0x7fffffff00000000) != 0) {
        iVar6 = LZCOUNT(uVar12);
      }
      local_29c[7] = iVar13;
      uVar12 = iVar6 + 0x31U & 0x1f;
      iVar13 = -(iVar6 + 0x31U >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_29c + iVar13 + 0x1c);
      uVar2 = (ulonglong)
              (*(int *)((int)local_29c + iVar13 + 0x20) << uVar12 | (uVar4 >> 1) >> (uVar12 ^ 0x1f))
      ;
      iVar13 = uVar4 << uVar12;
    }
    a_13.lo._4_4_ = (undefined4)uVar2;
    b_14.lo._4_4_ = local_124;
    b_14.lo._0_4_ = local_128;
    b_14.hi._0_4_ = iVar13;
    b_14.hi._4_4_ = a_13.lo._4_4_;
    a_13.lo._0_4_ = &local_120;
    __multf3(a_13,b_14);
    local_90 = local_120;
    local_88 = uStack_118;
    local_a0 = DAT_0003c1a0;
    local_98 = DAT_0003c1a8;
    add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    b_15.lo._4_4_ = local_124;
    b_15.lo._0_4_ = local_128;
    b_15.hi._0_4_ = local_80;
    b_15.hi._4_4_ = uStack_7c;
    a_14.lo._4_4_ = uStack_7c;
    a_14.lo._0_4_ = &local_110;
    __multf3(a_14,b_15);
    local_90 = local_110;
    local_88 = uStack_108;
    local_a0 = DAT_0003c1b0;
    local_98 = DAT_0003c1b8;
    add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    b_16.lo._4_4_ = local_124;
    b_16.lo._0_4_ = local_128;
    b_16.hi._0_4_ = local_80;
    b_16.hi._4_4_ = uStack_7c;
    a_15.lo._4_4_ = uStack_7c;
    a_15.lo._0_4_ = &local_100;
    __multf3(a_15,b_16);
    local_a0 = DAT_0003c1c0;
    local_98 = DAT_0003c1c8;
    add_f128(x,(f128)in_q1);
    uVar4 = uStack_7c;
    uVar12 = local_80;
    a_16.lo._0_4_ = &local_f0;
    b_17.lo._4_4_ = local_134;
    b_17.lo._0_4_ = local_138;
    b_17.hi._0_4_ = local_130;
    b_17.hi._4_4_ = local_12c;
    a_16.lo._4_4_ = extraout_r1;
    a_16.hi._4_4_ = local_13c;
    a_16.hi._0_4_ = local_140;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    __multf3(a_16,b_17);
    a_17.hi._4_4_ = uStack_ec;
    a_17.hi._0_4_ = local_f0;
    b_18.lo._4_4_ = local_e4;
    b_18.lo._0_4_ = local_e8;
    b_18.hi._0_4_ = uVar12;
    b_18.hi._4_4_ = uVar4;
    a_17.lo._4_4_ = local_e4;
    a_17.lo._0_4_ = &local_e0;
    __multf3(a_17,b_18);
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
    if (iVar10 == 0) {
      uVar4 = 0;
      uVar12 = 0;
    }
    else {
      bVar19 = iVar10 < 0;
      if (bVar19) {
        iVar10 = -iVar10;
      }
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_29c[2] = 0;
      local_29c[1] = 0;
      local_29c[0] = 0;
      auStack_2c0[7] = 0;
      auStack_2c0[6] = 0;
      auStack_2c0[5] = 0;
      auStack_2c0[4] = 0;
      uVar12 = 0x70 - (LZCOUNT(iVar10) ^ 0x1fU);
      uVar4 = uVar12 & 0x1f;
      iVar13 = -(uVar12 >> 3 & 0xc);
      auStack_2c0[8] = iVar10;
      uVar14 = *(uint *)((int)local_29c + iVar13 + 4);
      uVar12 = ((*(int *)((int)local_29c + iVar13 + 8) << uVar4 | (uVar14 >> 1) >> (uVar4 ^ 0x1f)) ^
               0x10000) + (LZCOUNT(iVar10) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      if (bVar19) {
        uVar12 = uVar12 | 0x80000000;
      }
      uVar4 = uVar14 << uVar4 | (*(uint *)((int)local_29c + iVar13) >> 1) >> (uVar4 ^ 0x1f);
    }
    b_19.lo._4_4_ = uVar12;
    b_19.lo._0_4_ = uVar4;
    b_19.hi._0_4_ = 0xb3580000;
    b_19.hi._4_4_ = 0xef311f12;
    a_18.lo._4_4_ = 0x3509f79f;
    a_18.lo._0_4_ = local_d0;
    a_18.hi = 0;
    __multf3(a_18,b_19);
    iVar10 = DAT_0003d270 + 0x3c71c + uVar17 * 0x20;
    local_90 = *(undefined8 *)(iVar10 + -0xfb0);
    local_88 = *(undefined8 *)(iVar10 + -0xfa8);
    add_f128(x,(f128)in_q1);
    b_20.lo._4_4_ = uVar12;
    b_20.lo._0_4_ = uVar4;
    b_20.hi._0_4_ = 0x69314bce;
    b_20.hi._4_4_ = 0x18a87a3e;
    a_19.lo._4_4_ = 0x2f04d5a6;
    a_19.lo._0_4_ = local_c0;
    a_19.hi = 0;
    __multf3(a_19,b_20);
    local_90 = *(undefined8 *)(iVar10 + -4000);
    local_88 = *(undefined8 *)(iVar10 + -0xf98);
    add_f128(x,(f128)in_q1);
    b_21.lo._4_4_ = local_134;
    b_21.lo._0_4_ = local_138;
    b_21.hi._0_4_ = 0x555f5a68;
    b_21.hi._4_4_ = 0xe32a6ab7;
    a_20.lo._4_4_ = 0xb1526e50;
    a_20.lo._0_4_ = &local_b0;
    a_20.hi._4_4_ = local_13c;
    a_20.hi._0_4_ = local_140;
    __multf3(a_20,b_21);
    local_a0 = local_e0;
    add_f128(x,(f128)in_q1);
    local_a0 = local_b0;
    local_98 = uStack_a8;
    add_f128(x,(f128)in_q1);
    add_f128(x,(f128)in_q1);
    goto LAB_0003d170;
  }
                    /* Unresolved local var: f128 f@[???]
                       Unresolved local var: f128 g@[???]
                       Unresolved local var: f128 u@[???]
                       Unresolved local var: f128 v@[???]
                       Unresolved local var: f128 uv@[???]
                       Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p17@[???]
                       Unresolved local var: f64 p15@[???]
                       Unresolved local var: f128 p13@[???]
                       Unresolved local var: f128 p11@[???]
                       Unresolved local var: f128 p9@[???]
                       Unresolved local var: f128 p7@[???]
                       Unresolved local var: f128 p5@[???]
                       Unresolved local var: f128 q_hi@[???]
                       Unresolved local var: f128 f_hi@[???]
                       Unresolved local var: f128 f_lo@[???]
                       Unresolved local var: f128 u_hi@[???]
                       Unresolved local var: f128 u_lo@[???]
                       Unresolved local var: f128 t_hi@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_90 = DAT_0003b660;
  local_88 = DAT_0003b668;
  add_f128(x,(f128)in_q1);
  uVar16 = local_74;
  uVar14 = local_78;
  uVar4 = uStack_7c;
  uVar12 = local_80;
  local_a0 = DAT_0003b670;
  local_98 = DAT_0003b678;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a.lo._0_4_ = &local_1e0;
  b.hi._0_4_ = local_80;
  b.lo = 0x3fff000000000000;
  b.hi._4_4_ = uStack_7c;
  a.lo._4_4_ = uStack_7c;
  a.hi = 0;
  __divtf3(a,b);
  b_00.hi._0_4_ = uVar12;
  b_00.lo = 0x4000000000000000;
  b_00.hi._4_4_ = uVar4;
  __multf3((compiler_rt_f128__struct_0_Abi__struct_1)ZEXT416(&local_1d0),b_00);
  a_00.lo._0_4_ = &local_1c0;
  b_01.lo._4_4_ = local_1c4;
  b_01.lo._0_4_ = local_1c8;
  b_01.hi._0_4_ = local_1e0;
  b_01.hi._4_4_ = uStack_1dc;
  a_00.lo._4_4_ = local_1c4;
  a_00.hi = local_1d0;
  __multf3(a_00,b_01);
  a_02.hi._4_4_ = uStack_1bc;
  a_02.hi._0_4_ = local_1c0;
  a_01.hi._4_4_ = uStack_1bc;
  a_01.hi._0_4_ = local_1c0;
  a_01.lo._0_4_ = &local_1b0;
  b_02.lo._4_4_ = local_1b4;
  b_02.lo._0_4_ = uStack_1b8;
  b_02.hi._0_4_ = local_1c0;
  b_02.hi._4_4_ = uStack_1bc;
  a_01.lo._4_4_ = a_00.lo._4_4_;
  __multf3(a_01,b_02);
  a_02.lo._0_4_ = &local_1a0;
  b_03.lo._4_4_ = local_1b4;
  b_03.lo._0_4_ = uStack_1b8;
  b_03.hi._0_4_ = local_1b0;
  b_03.hi._4_4_ = local_1ac;
  a_02.lo._4_4_ = a_01.lo._4_4_;
  __multf3(a_02,b_03);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
  uVar17 = local_1a4 & 0x7fffffff;
  if (uVar17 + 0xc3ff0000 < uVar17 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar7 = local_1ac >> 0x1c | local_1a8 << 4;
    uVar9 = local_1a4 << 4 | local_1a8 >> 0x1c;
    uVar17 = local_1ac & 0xfffffff;
    if (uVar17 < 0x8000000 || 0x8000000 - uVar17 < (uint)(local_1b0 == 0)) {
      uVar9 = uVar9 + 0x40000000;
      if (local_1b0 == 0 && uVar17 == 0x8000000) {
        uVar17 = local_1ac >> 0x1c & 1;
        bVar19 = CARRY4(uVar7,uVar17);
        uVar7 = uVar7 + uVar17;
        goto LAB_0003baf8;
      }
    }
    else {
      bVar19 = 0xfffffffe < uVar7;
      uVar7 = uVar7 + 1;
      uVar9 = uVar9 + 0x40000000 + (uint)bVar19;
    }
  }
  else if (uVar17 < 0x7fff0000 ||
           0x7fff0000 - uVar17 < (uint)(-local_1a8 < (uint)(-local_1ac < (uint)(local_1b0 == 0)))) {
    if (uVar17 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar11 = 0x3c01 - (uVar17 >> 0x10);
      uVar7 = 0;
      uVar9 = 0;
      if (uVar11 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar7 = (uVar17 >> 0x10) - 1;
        local_2c4 = 0;
        auStack_2c0[0] = local_1b0;
        auStack_2c0[1] = local_1ac;
        auStack_2c0[3] = local_1a4 & 0xffff | 0x10000;
        local_2c8 = 0;
        local_2cc = 0;
        local_2d0 = 0;
        auStack_2c0[2] = local_1a8;
        iVar10 = -(uVar7 >> 3 & 0xc);
        auStack_320[0xc] = local_1b0;
        uVar9 = *(uint *)((int)local_3c0 + iVar10 + 0x104);
        local_2e4 = auStack_2c0[3];
        local_2d4 = 0;
        local_2d8 = 0;
        local_2dc = 0;
        local_2e0 = 0;
        uVar17 = *(uint *)((int)local_3c0 + iVar10 + 0x108) |
                 *(uint *)((int)local_3c0 + iVar10 + 0x100);
        local_2ec = local_1ac;
        local_2e8 = local_1a8;
        uVar15 = (uVar11 & 0x7f) >> 5;
        uVar7 = uVar7 & 0x1f;
        uVar11 = uVar11 & 0x1f;
        bVar19 = (uVar17 | uVar9 | *(uint *)((int)local_3c0 + iVar10 + 0x10c)) << uVar7 != 0 ||
                 ((uVar9 | uVar17) >> 1) >> (uVar7 ^ 0x1f) != 0;
        uVar17 = uVar11 ^ 0x1f;
        iVar10 = (local_3c0[uVar15 + 0x35] << 1) << uVar17;
        uVar9 = local_3c0[uVar15 + 0x36] >> uVar11 | (local_3c0[uVar15 + 0x37] << 1) << uVar17;
        uVar17 = local_3c0[uVar15 + 0x35] >> uVar11 | (local_3c0[uVar15 + 0x36] << 1) << uVar17;
        uVar18 = uVar17 & 0xfffffff;
        uVar17 = uVar17 >> 0x1c;
        uVar7 = uVar17 | uVar9 << 4;
        uVar9 = (local_3c0[uVar15 + 0x37] >> uVar11) << 4 | uVar9 >> 0x1c;
        if (uVar18 < 0x8000001 &&
            (uint)((local_3c0[uVar15 + 0x34] >> uVar11 != 0 || iVar10 != 0) || bVar19) <=
            uVar18 + 0xf8000000) {
          if (((local_3c0[uVar15 + 0x34] >> uVar11 != 0 || iVar10 != 0) || bVar19) ||
              uVar18 != 0x8000000) goto LAB_0003bc58;
          uVar17 = uVar17 & 1;
          bVar19 = CARRY4(uVar17,uVar7);
          uVar7 = uVar17 + uVar7;
        }
        else {
          bVar19 = 0xfffffffe < uVar7;
          uVar7 = uVar7 + 1;
        }
LAB_0003baf8:
        uVar9 = uVar9 + bVar19;
      }
    }
    else {
      uVar7 = 0;
      uVar9 = 0x7ff00000;
    }
  }
  else {
    uVar7 = local_1ac >> 0x1c | local_1a8 << 4;
    uVar9 = (local_1a4 & 0x7fff) << 4 | local_1a8 >> 0x1c | 0x7ff80000;
  }
LAB_0003bc58:
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  dVar20 = (double)CONCAT44(uVar9 | local_1a4 & 0x80000000,uVar7);
  dVar20 = DAT_0003c048 + (DAT_0003c040 + dVar20 * DAT_0003c038) * dVar20;
  iVar10 = SUB84(dVar20,0);
  uVar17 = (uint)((ulonglong)dVar20 >> 0x20) & 0x7fffffff;
  if ((uVar17 - 0x100000 < 0x7fe00000) || (0x7fefffff < uVar17)) {
    uVar2 = (longlong)dVar20 << 0x1c;
    iVar10 = 0;
  }
  else if (iVar10 == 0 && ((ulonglong)dVar20 & 0x7fffffff00000000) == 0) {
    iVar10 = 0;
    uVar2 = 0;
  }
  else {
                    /* Unresolved local var: u32 resultExponent@[???] */
    auStack_320[0xb] = 0;
    auStack_320[10] = 0;
    auStack_320[7] = 0;
    auStack_320[6] = 0;
    auStack_320[5] = 0;
    auStack_320[4] = 0;
    iVar13 = LZCOUNT(iVar10) + 0x20;
    auStack_320[9] = uVar17;
    if (((ulonglong)dVar20 & 0x7fffffff00000000) != 0) {
      iVar13 = LZCOUNT(uVar17);
    }
    auStack_320[8] = iVar10;
    uVar17 = iVar13 + 0x31U & 0x1f;
    iVar10 = -(iVar13 + 0x31U >> 3 & 0xc);
    uVar7 = *(uint *)((int)local_3c0 + iVar10 + 0xc0);
    uVar2 = (ulonglong)
            (*(int *)((int)local_3c0 + iVar10 + 0xc4) << uVar17 | (uVar7 >> 1) >> (uVar17 ^ 0x1f));
    iVar10 = uVar7 << uVar17;
  }
  a_05.lo._4_4_ = (undefined4)uVar2;
  b_06.lo._4_4_ = local_1a4;
  b_06.lo._0_4_ = local_1a8;
  b_06.hi._0_4_ = iVar10;
  b_06.hi._4_4_ = a_05.lo._4_4_;
  a_05.lo._0_4_ = &local_190;
  a_05.hi._4_4_ = local_1ac;
  a_05.hi._0_4_ = local_1b0;
  __multf3(a_05,b_06);
  local_90 = local_190;
  local_88 = uStack_188;
  local_a0 = DAT_0003c050;
  local_98 = DAT_0003c058;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_07.lo._4_4_ = local_1a4;
  b_07.lo._0_4_ = local_1a8;
  b_07.hi._0_4_ = local_80;
  b_07.hi._4_4_ = uStack_7c;
  a_06.lo._4_4_ = uStack_7c;
  a_06.lo._0_4_ = &local_180;
  a_06.hi._4_4_ = local_1ac;
  a_06.hi._0_4_ = local_1b0;
  __multf3(a_06,b_07);
  local_90 = local_180;
  local_88 = uStack_178;
  local_a0 = DAT_0003c060;
  local_98 = DAT_0003c068;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_08.lo._4_4_ = local_1a4;
  b_08.lo._0_4_ = local_1a8;
  b_08.hi._0_4_ = local_80;
  b_08.hi._4_4_ = uStack_7c;
  a_07.lo._4_4_ = uStack_7c;
  a_07.lo._0_4_ = &local_170;
  a_07.hi._4_4_ = local_1ac;
  a_07.hi._0_4_ = local_1b0;
  __multf3(a_07,b_08);
  local_90 = local_170;
  local_88 = uStack_168;
  local_a0 = DAT_0003c070;
  local_98 = DAT_0003c078;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_09.lo._4_4_ = local_1a4;
  b_09.lo._0_4_ = local_1a8;
  b_09.hi._0_4_ = local_80;
  b_09.hi._4_4_ = uStack_7c;
  a_08.lo._4_4_ = uStack_7c;
  a_08.lo._0_4_ = &local_160;
  a_08.hi._4_4_ = local_1ac;
  a_08.hi._0_4_ = local_1b0;
  __multf3(a_08,b_09);
  local_a0 = DAT_0003c080;
  local_98 = DAT_0003c088;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_10.lo._4_4_ = local_1a4;
  b_10.lo._0_4_ = local_1a8;
  b_10.hi._0_4_ = local_80;
  b_10.hi._4_4_ = uStack_7c;
  a_09.lo._4_4_ = uStack_7c;
  a_09.lo._0_4_ = &local_150;
  a_09.hi._4_4_ = local_1ac;
  a_09.hi._0_4_ = local_1b0;
  __multf3(a_09,b_10);
  local_a0 = DAT_0003c090;
  local_98 = DAT_0003c098;
  add_f128(x,(f128)in_q1);
  uVar7 = uStack_7c;
  uVar17 = local_80;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_10.lo._0_4_ = &local_140;
  b_11.lo._4_4_ = local_194;
  b_11.lo._0_4_ = local_198;
  b_11.hi._0_4_ = 0x8e3f924d;
  b_11.hi._4_4_ = 0xecc6f1cf;
  a_10.lo._4_4_ = 0x7636f435;
  a_10.hi._4_4_ = local_19c;
  a_10.hi._0_4_ = local_1a0;
  __multf3(a_10,b_11);
  a_11.lo._0_4_ = &local_130;
  b_12.lo._4_4_ = local_194;
  b_12.lo._0_4_ = local_198;
  b_12.hi._0_4_ = local_1b0;
  b_12.hi._4_4_ = local_1ac;
  a_11.lo._4_4_ = a_10.lo._4_4_;
  a_11.hi._4_4_ = local_19c;
  a_11.hi._0_4_ = local_1a0;
  __multf3(a_11,b_12);
  a_12.hi._4_4_ = local_12c;
  a_12.hi._0_4_ = local_130;
  b_13.lo._4_4_ = local_124;
  b_13.lo._0_4_ = local_128;
  b_13.hi._0_4_ = uVar17;
  b_13.hi._4_4_ = uVar7;
  a_12.lo._4_4_ = local_124;
  a_12.lo._0_4_ = &local_120;
  __multf3(a_12,b_13);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
  uVar17 = uVar16 & 0x7fffffff;
  if (uVar17 + 0xc3ff0000 < uVar17 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar17 = uVar4 & 0xfffffff;
    uVar7 = uVar4 >> 0x1c | uVar14 << 4;
    uVar11 = uVar16 << 4 | uVar14 >> 0x1c;
    if (uVar17 < 0x8000000 || 0x8000000 - uVar17 < (uint)(uVar12 == 0)) {
      uVar11 = uVar11 + 0x40000000;
      if (uVar12 == 0 && uVar17 == 0x8000000) {
        uVar12 = uVar4 >> 0x1c & 1;
        bVar19 = CARRY4(uVar7,uVar12);
        uVar7 = uVar7 + uVar12;
        uVar11 = uVar11 + bVar19;
      }
    }
    else {
      bVar19 = 0xfffffffe < uVar7;
      uVar7 = uVar7 + 1;
      uVar11 = uVar11 + 0x40000000 + (uint)bVar19;
    }
  }
  else if (uVar17 < 0x7fff0000 ||
           0x7fff0000 - uVar17 < (uint)(-uVar14 < (uint)(-uVar4 < (uint)(uVar12 == 0)))) {
    if (uVar17 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar9 = 0x3c01 - (uVar17 >> 0x10);
      uVar7 = 0;
      uVar11 = 0;
      if (uVar9 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar17 = (uVar17 >> 0x10) - 1;
        local_324 = 0;
        auStack_320[0] = uVar12;
        auStack_320[1] = uVar4;
        auStack_320[3] = uVar16 & 0xffff | 0x10000;
        local_328 = 0;
        local_32c = 0;
        uVar7 = uVar17 & 0x1f;
        local_330 = 0;
        auStack_320[2] = uVar14;
        iVar10 = -(uVar17 >> 3 & 0xc);
        auStack_380[0xc] = uVar12;
        uVar17 = *(uint *)((int)local_3c0 + iVar10 + 0xa4);
        local_334 = 0;
        local_338 = 0;
        local_33c = 0;
        local_340 = 0;
        uVar12 = *(uint *)((int)local_3c0 + iVar10 + 0xa8) |
                 *(uint *)((int)local_3c0 + iVar10 + 0xa0);
        local_344 = auStack_320[3];
        auStack_380[0xd] = uVar4;
        auStack_380[0xe] = uVar14;
        uVar18 = (uVar9 & 0x7f) >> 5;
        bVar19 = (uVar12 | uVar17 | *(uint *)((int)local_3c0 + iVar10 + 0xac)) << uVar7 != 0;
        bVar3 = ((uVar17 | uVar12) >> 1) >> (uVar7 ^ 0x1f) != 0;
        uVar9 = uVar9 & 0x1f;
        uVar12 = uVar9 ^ 0x1f;
        iVar10 = (local_3c0[uVar18 + 0x1d] << 1) << uVar12;
        uVar4 = local_3c0[uVar18 + 0x1e] >> uVar9 | (local_3c0[uVar18 + 0x1f] << 1) << uVar12;
        uVar14 = local_3c0[uVar18 + 0x1d] >> uVar9 | (local_3c0[uVar18 + 0x1e] << 1) << uVar12;
        uVar12 = uVar14 >> 0x1c;
        uVar7 = uVar12 | uVar4 << 4;
        uVar11 = (local_3c0[uVar18 + 0x1f] >> uVar9) << 4 | uVar4 >> 0x1c;
        uVar14 = uVar14 & 0xfffffff;
        if (uVar14 < 0x8000001 &&
            (uint)((local_3c0[uVar18 + 0x1c] >> uVar9 != 0 || iVar10 != 0) || (bVar19 || bVar3)) <=
            uVar14 + 0xf8000000) {
          if (((local_3c0[uVar18 + 0x1c] >> uVar9 != 0 || iVar10 != 0) || (bVar19 || bVar3)) ||
              uVar14 != 0x8000000) goto LAB_0003c958;
          uVar12 = uVar12 & 1;
          bVar19 = CARRY4(uVar12,uVar7);
          uVar7 = uVar12 + uVar7;
        }
        else {
          bVar19 = 0xfffffffe < uVar7;
          uVar7 = uVar7 + 1;
        }
        uVar11 = uVar11 + bVar19;
      }
    }
    else {
      uVar7 = 0;
      uVar11 = 0x7ff00000;
    }
  }
  else {
    uVar7 = uVar4 >> 0x1c | uVar14 << 4;
    uVar11 = (uVar16 & 0x7fff) << 4 | uVar14 >> 0x1c | 0x7ff80000;
  }
LAB_0003c958:
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  uVar12 = uVar11 & 0x7fffffff;
  if (uVar12 - 0x100000 < 0x7fe00000) {
    uVar4 = uVar7 >> 4 | uVar11 << 0x1c;
    uVar12 = (uVar12 >> 4) + 0x3c000000;
LAB_0003c9b0:
    uVar7 = uVar7 << 0x1c;
    iVar10 = 0;
  }
  else {
    if (0x7fefffff < uVar12) {
      uVar4 = uVar7 >> 4 | uVar11 << 0x1c;
      uVar12 = uVar12 >> 4 | 0x7fff0000;
      goto LAB_0003c9b0;
    }
    if (uVar7 == 0 && uVar12 == 0) {
      iVar10 = 0;
      uVar7 = 0;
      uVar4 = 0;
      uVar12 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      auStack_380[8] = uVar7;
      iVar13 = LZCOUNT(uVar7) + 0x20;
      if (uVar12 != 0) {
        iVar13 = LZCOUNT(uVar12);
      }
      auStack_380[0xb] = 0;
      auStack_380[10] = 0;
      auStack_380[7] = 0;
      auStack_380[6] = 0;
      auStack_380[5] = 0;
      auStack_380[4] = 0;
      auStack_380[9] = uVar12;
      uVar12 = iVar13 + 0x31U & 0x1f;
      uVar17 = uVar12 ^ 0x1f;
      iVar6 = -(iVar13 + 0x31U >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_3c0 + iVar6 + 0x60);
      uVar14 = *(uint *)((int)local_3c0 + iVar6 + 100);
      uVar9 = *(uint *)((int)local_3c0 + iVar6 + 0x68);
      iVar10 = uVar4 << uVar12;
      uVar7 = uVar14 << uVar12 | (uVar4 >> 1) >> uVar17;
      uVar4 = uVar9 << uVar12 | (uVar14 >> 1) >> uVar17;
      uVar12 = (*(int *)((int)local_3c0 + iVar6 + 0x6c) << uVar12 | (uVar9 >> 1) >> uVar17) ^
               0x10000 | (0x3c01 - (iVar13 + 0x75U & 0x7f)) * 0x10000;
    }
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_88 = CONCAT44(uVar12 | uVar11 & 0x80000000 | uVar16 & 0x80000000,uVar4) ^ 0x8000000000000000
  ;
  local_90 = CONCAT44(uVar7,iVar10);
  add_f128(x,(f128)in_q1);
  uVar4 = uStack_7c;
  uVar12 = local_80;
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
  uVar14 = local_1b4 & 0x7fffffff;
  if (uVar14 + 0xc3ff0000 < uVar14 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar14 = uStack_1bc & 0xfffffff;
    uVar16 = uStack_1bc >> 0x1c | uStack_1b8 << 4;
    uVar17 = local_1b4 << 4 | uStack_1b8 >> 0x1c;
    if (uVar14 < 0x8000000 || 0x8000000 - uVar14 < (uint)(local_1c0 == 0)) {
      uVar17 = uVar17 + 0x40000000;
      if (local_1c0 == 0 && uVar14 == 0x8000000) {
        uVar14 = uStack_1bc >> 0x1c & 1;
        bVar19 = CARRY4(uVar16,uVar14);
        uVar16 = uVar16 + uVar14;
        uVar17 = uVar17 + bVar19;
      }
    }
    else {
      bVar19 = 0xfffffffe < uVar16;
      uVar16 = uVar16 + 1;
      uVar17 = uVar17 + 0x40000000 + (uint)bVar19;
    }
  }
  else if (uVar14 < 0x7fff0000 ||
           0x7fff0000 - uVar14 < (uint)(-uStack_1b8 < (uint)(-uStack_1bc < (uint)(local_1c0 == 0))))
  {
    if (uVar14 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar9 = 0x3c01 - (uVar14 >> 0x10);
      uVar16 = 0;
      uVar17 = 0;
      if (uVar9 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar14 = (uVar14 >> 0x10) - 1;
        local_384 = 0;
        auStack_380[0] = local_1c0;
        auStack_380[1] = uStack_1bc;
        auStack_380[3] = local_1b4 & 0xffff | 0x10000;
        local_388 = 0;
        local_38c = 0;
        uVar16 = uVar14 & 0x1f;
        local_390 = 0;
        auStack_380[2] = uStack_1b8;
        iVar13 = -(uVar14 >> 3 & 0xc);
        local_3c0[4] = local_1c0;
        uVar17 = *(uint *)((int)local_3c0 + iVar13 + 0x44);
        local_394 = 0;
        local_398 = 0;
        local_39c = 0;
        local_3a0 = 0;
        uVar14 = *(uint *)((int)local_3c0 + iVar13 + 0x48) |
                 *(uint *)((int)local_3c0 + iVar13 + 0x40);
        local_3a4 = auStack_380[3];
        local_3c0[5] = uStack_1bc;
        local_3c0[6] = uStack_1b8;
        uVar18 = (uVar9 & 0x7f) >> 5;
        bVar19 = (uVar14 | uVar17 | *(uint *)((int)local_3c0 + iVar13 + 0x4c)) << uVar16 != 0;
        bVar3 = ((uVar17 | uVar14) >> 1) >> (uVar16 ^ 0x1f) != 0;
        uVar9 = uVar9 & 0x1f;
        uVar14 = uVar9 ^ 0x1f;
        iVar13 = (local_3c0[uVar18 + 5] << 1) << uVar14;
        uVar16 = local_3c0[uVar18 + 6] >> uVar9 | (local_3c0[uVar18 + 7] << 1) << uVar14;
        uVar11 = local_3c0[uVar18 + 5] >> uVar9 | (local_3c0[uVar18 + 6] << 1) << uVar14;
        uVar14 = uVar11 >> 0x1c;
        uVar17 = (local_3c0[uVar18 + 7] >> uVar9) << 4 | uVar16 >> 0x1c;
        uVar16 = uVar14 | uVar16 << 4;
        uVar11 = uVar11 & 0xfffffff;
        if (uVar11 < 0x8000001 &&
            (uint)((local_3c0[uVar18 + 4] >> uVar9 != 0 || iVar13 != 0) || (bVar19 || bVar3)) <=
            uVar11 + 0xf8000000) {
          if (((local_3c0[uVar18 + 4] >> uVar9 != 0 || iVar13 != 0) || (bVar19 || bVar3)) ||
              uVar11 != 0x8000000) goto LAB_0003cd50;
          uVar14 = uVar14 & 1;
          bVar19 = CARRY4(uVar14,uVar16);
          uVar16 = uVar14 + uVar16;
        }
        else {
          bVar19 = 0xfffffffe < uVar16;
          uVar16 = uVar16 + 1;
        }
        uVar17 = uVar17 + bVar19;
      }
    }
    else {
      uVar16 = 0;
      uVar17 = 0x7ff00000;
    }
  }
  else {
    uVar16 = uStack_1bc >> 0x1c | uStack_1b8 << 4;
    uVar17 = (local_1b4 & 0x7fff) << 4 | uStack_1b8 >> 0x1c | 0x7ff80000;
  }
LAB_0003cd50:
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  uVar14 = uVar17 & 0x7fffffff;
  if (uVar14 - 0x100000 < 0x7fe00000) {
    uVar9 = uVar16 >> 4 | uVar17 << 0x1c;
    uVar14 = (uVar14 >> 4) + 0x3c000000;
LAB_0003cdb4:
    uVar16 = uVar16 << 0x1c;
    iVar13 = 0;
  }
  else {
    if (0x7fefffff < uVar14) {
      uVar14 = uVar14 >> 4 | 0x7fff0000;
      uVar9 = uVar16 >> 4 | uVar17 << 0x1c;
      goto LAB_0003cdb4;
    }
    if (uVar16 == 0 && uVar14 == 0) {
      iVar13 = 0;
      uVar16 = 0;
      uVar9 = 0;
      uVar14 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      local_3c0[0] = uVar16;
      iVar6 = LZCOUNT(uVar16) + 0x20;
      if (uVar14 != 0) {
        iVar6 = LZCOUNT(uVar14);
      }
      local_3c0[1] = uVar14;
      local_3c0[3] = 0;
      uVar11 = iVar6 + 0x31U & 0x1f;
      local_3c0[2] = 0;
      uVar14 = uVar11 ^ 0x1f;
      iVar1 = -(iVar6 + 0x31U >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_3c0 + iVar1 + 4);
      uVar18 = *(uint *)((int)local_3c0 + iVar1 + 8);
      uVar16 = uVar9 << uVar11 | (*(uint *)((int)local_3c0 + iVar1) >> 1) >> uVar14;
      uVar9 = uVar18 << uVar11 | (uVar9 >> 1) >> uVar14;
      iVar13 = *(uint *)((int)local_3c0 + iVar1) << uVar11;
      uVar14 = (*(int *)((int)local_3c0 + iVar1 + 0xc) << uVar11 | (uVar18 >> 1) >> uVar14) ^
               0x10000 | (0x3c01 - (iVar6 + 0x75U & 0x7f)) * 0x10000;
    }
  }
  uVar14 = uVar14 | uVar17 & 0x80000000 | local_1b4 & 0x80000000;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_88 = CONCAT44(uVar14,uVar9) ^ 0x8000000000000000;
  local_90 = CONCAT44(uVar16,iVar13);
  add_f128(x,(f128)in_q1);
  b_22.hi._0_4_ = local_80;
  b_22.lo = 0x4000000000000000;
  b_22.hi._4_4_ = uStack_7c;
  a_21.lo._4_4_ = uStack_7c;
  a_21.lo._0_4_ = &local_110;
  a_21.hi = 0;
  __multf3(a_21,b_22);
  b_23.lo._4_4_ = uVar14;
  b_23.lo._0_4_ = uVar9;
  b_23.hi._0_4_ = iVar10;
  b_23.hi._4_4_ = uVar7;
  a_22.lo._4_4_ = a_21.lo._4_4_;
  a_22.lo._0_4_ = &local_100;
  a_22.hi._4_4_ = uVar16;
  a_22.hi._0_4_ = iVar13;
  __multf3(a_22,b_23);
  uVar18 = DAT_0003d268._4_4_;
  uVar11 = (uint)DAT_0003d268;
  uVar7 = DAT_0003d260._4_4_;
  uVar17 = (uint)DAT_0003d260;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_a0 = local_110;
  local_98 = uStack_108;
  local_90 = CONCAT44(uStack_fc ^ DAT_0003d260._4_4_,local_100 ^ (uint)DAT_0003d260);
  local_88 = CONCAT44(uStack_f4 ^ DAT_0003d268._4_4_,uStack_f8 ^ (uint)DAT_0003d268);
  add_f128(x,(f128)in_q1);
  b_24.lo._4_4_ = uVar14;
  b_24.lo._0_4_ = uVar9;
  b_24.hi._0_4_ = uVar12;
  b_24.hi._4_4_ = uVar4;
  a_23.lo._4_4_ = extraout_r1_00;
  a_23.lo._0_4_ = &local_f0;
  a_23.hi._4_4_ = uVar16;
  a_23.hi._0_4_ = iVar13;
  __multf3(a_23,b_24);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_90 = CONCAT44(uStack_ec ^ uVar7,local_f0 ^ uVar17);
  local_88 = CONCAT44(local_e4 ^ uVar18,local_e8 ^ uVar11);
  add_f128(x,(f128)in_q1);
  a_24.hi._4_4_ = uStack_7c;
  a_24.hi._0_4_ = local_80;
  a_24.lo._0_4_ = &local_e0;
  b_25.lo._4_4_ = local_74;
  b_25.lo._0_4_ = local_78;
  b_25.hi._0_4_ = local_1e0;
  b_25.hi._4_4_ = uStack_1dc;
  a_24.lo._4_4_ = local_74;
  __multf3(a_24,b_25);
  a_25.lo._0_4_ = local_d0;
  b_26.lo._4_4_ = uVar14;
  b_26.lo._0_4_ = uVar9;
  b_26.hi._0_4_ = 0;
  b_26.hi._4_4_ = 0xe0000000;
  a_25.lo._4_4_ = 0x3ffdbcb7;
  a_25.hi._4_4_ = uVar16;
  a_25.hi._0_4_ = iVar13;
  __multf3(a_25,b_26);
  b_27.lo._4_4_ = local_d4;
  b_27.lo._0_4_ = local_d8;
  b_27.hi._0_4_ = 0;
  b_27.hi._4_4_ = 0xe0000000;
  a_26.lo._4_4_ = a_25.lo._4_4_;
  a_26.lo._0_4_ = local_c0;
  a_26.hi = local_e0;
  __multf3(a_26,b_27);
  b_28.lo._4_4_ = local_1b4;
  b_28.lo._0_4_ = uStack_1b8;
  b_28.hi._0_4_ = 0xe3460246;
  b_28.hi._4_4_ = 0x33dc323e;
  a_27.lo._4_4_ = 0x5baaafad;
  a_27.lo._0_4_ = &local_b0;
  a_27.hi._4_4_ = uStack_1bc;
  a_27.hi._0_4_ = local_1c0;
  __multf3(a_27,b_28);
  local_90 = local_b0;
  local_88 = uStack_a8;
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_90 = CONCAT44(uStack_7c ^ uVar7,local_80 ^ uVar17);
  local_88 = CONCAT44(local_74 ^ uVar18,local_78 ^ uVar11);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  local_90 = local_120;
  local_88 = uStack_118;
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
LAB_0003d170:
  *in_r0 = local_80;
  in_r0[1] = uStack_7c;
  in_r0[2] = local_78;
  in_r0[3] = local_74;
  return;
}

