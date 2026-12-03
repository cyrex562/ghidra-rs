
void log2_f128(f128 x)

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
  bool bVar3;
  uint *in_r0;
  uint uVar4;
  uint *puVar5;
  int iVar6;
  uint *in_r1;
  undefined4 extraout_r1;
  uint uVar7;
  int *piVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint *puVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  bool bVar20;
  undefined1 in_q1 [16];
  double dVar21;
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
  uint local_240 [7];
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
  undefined8 local_160;
  undefined8 uStack_158;
  uint local_150;
  uint uStack_14c;
  uint uStack_148;
  uint uStack_144;
  uint local_140;
  uint uStack_13c;
  uint local_138;
  uint local_134;
  undefined4 local_130;
  undefined4 local_12c;
  undefined4 local_128;
  undefined4 local_124;
  int local_120;
  uint uStack_11c;
  uint uStack_118;
  uint uStack_114;
  undefined8 local_110;
  undefined8 uStack_108;
  uint local_100;
  uint uStack_fc;
  uint uStack_f8;
  uint uStack_f4;
  uint local_f0;
  uint uStack_ec;
  uint uStack_e8;
  uint uStack_e4;
  u64 local_e0;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  uint local_80;
  uint uStack_7c;
  uint local_78;
  uint local_74;
  
  uVar4 = in_r1[3];
  uVar12 = in_r1[2];
  local_98 = *(ulonglong *)(in_r1 + 2);
  uVar18 = uVar4 & 0x7fffffff;
  uVar14 = *in_r1;
  uVar17 = in_r1[1];
  local_a0 = *(undefined8 *)in_r1;
  if ((~uVar4 & 0x7fff0000) == 0) {
    if (uVar18 < 0x7fff0000 ||
        0x7fff0000 - uVar18 < (uint)(-uVar12 < (uint)(-uVar17 < (uint)(uVar14 == 0)))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???] */
      if (uVar18 < 0x7fff0000 ||
          0x7fff0000 - uVar18 < (uint)(-uVar12 < (uint)(-uVar17 < (uint)(uVar14 == 0)))) {
        if ((int)uVar4 < 0x7fff0000) {
          piVar8 = (int *)(DAT_00039e54 + 0x38ee8);
        }
        else {
          piVar8 = (int *)(DAT_0003a078 + 0x390bc);
          if ((uVar14 == 0 && uVar12 == 0) && (uVar17 == 0 && uVar4 == 0x7fff0000)) {
            piVar8 = (int *)(DAT_0003a074 + 0x390b8);
          }
        }
      }
      else {
        piVar8 = (int *)(DAT_00039a90 + 0x38bc0);
      }
      if (((piVar8[1] & 1U) != 0) && (*piVar8 == 0)) {
        uVar14 = *in_r1;
        uVar4 = in_r1[1];
        uVar12 = in_r1[2];
        uVar17 = in_r1[3];
        goto LAB_000390dc;
      }
      goto LAB_00038bd4;
    }
LAB_00038ec4:
    puVar16 = (uint *)(DAT_00039e50 + 0x38ed0);
LAB_00038ecc:
    uVar14 = *puVar16;
    uVar4 = puVar16[1];
    uVar12 = puVar16[2];
    uVar17 = puVar16[3];
LAB_000390dc:
    *in_r0 = uVar14;
    in_r0[1] = uVar4;
                    /* Unresolved local var: f128 y@[???] */
    in_r0[2] = uVar12;
    in_r0[3] = uVar17;
    return;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  if (uVar18 < 0x7fff0000 ||
      0x7fff0000 - uVar18 < (uint)(-uVar12 < (uint)(-uVar17 < (uint)(uVar14 == 0)))) {
LAB_00038bd4:
    if (((int)uVar4 < 0) || ((uVar14 == 0 && uVar12 == 0) && (uVar17 == 0 && uVar18 == 0))) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
      if ((int)uVar4 < 0 && ((uVar14 != 0 || uVar12 != 0) || (uVar17 != 0 || uVar18 != 0)))
      goto LAB_00038ec4;
      puVar16 = (uint *)(DAT_00039e4c + 0x38ec4);
      goto LAB_00038ecc;
    }
  }
  local_200[4] = 0;
  local_200[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  local_200[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  uStack_1e4 = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  bVar20 = 0x3ce5e31f < uVar17 || CARRY4(uVar17 + 0xc31a1ce0,(uint)(0xe0609358 < uVar14));
  uVar9 = uVar17 + 0xc31a1ce0 + (uint)(0xe0609358 < uVar14);
  uVar11 = uVar12 + 0x40438fd5 + (uint)bVar20;
  uVar7 = uVar4 + 0xc0011f05 +
          (uint)(0xbfbc702a < uVar12 || CARRY4(uVar12 + 0x40438fd5,(uint)bVar20));
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 aInt@[???] */
  if ((0x7fff0000 < uVar18 ||
       uVar18 + 0x80010000 < (uint)(uVar12 != 0 || uVar12 < (uVar17 != 0 || uVar17 < (uVar14 != 0)))
      ) || (0x2f86 < uVar7 &&
            (uint)(uVar11 < 0xf5bb6324 ||
                  0xf5bb6324 - uVar11 <
                  (uint)(uVar9 < 0x9aefce80 ||
                        0x9aefce80 - uVar9 < (uint)(uVar14 + 0x1f9f6ca7 < 0x39819271))) <=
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
      iVar13 = LZCOUNT(uVar14) + 0x20;
      local_20c = 0;
      local_210 = 0;
      iVar10 = LZCOUNT(uVar12) + 0x20;
      local_200[3] = uVar4;
      if (uVar4 != 0) {
        iVar10 = LZCOUNT(uVar4);
      }
      if (uVar17 != 0) {
        iVar13 = LZCOUNT(uVar17);
      }
      if (uVar12 == 0 && uVar4 == 0) {
        iVar10 = iVar13 + 0x40;
      }
      uVar18 = iVar10 + 0x71;
      local_200[0] = uVar14;
      local_200[1] = uVar17;
      local_200[2] = uVar12;
      iVar10 = -(uVar18 >> 3 & 0xc);
      uVar14 = *(uint *)((int)local_29c + iVar10 + 0x9c);
      uVar9 = *(uint *)((int)local_29c + iVar10 + 0xa0);
      uVar12 = *(uint *)((int)local_29c + iVar10 + 0xa4);
      uVar7 = uVar18 & 0x1f;
      uVar11 = uVar7 ^ 0x1f;
      uVar17 = uVar9 << uVar7 | (uVar14 >> 1) >> uVar11;
      uVar4 = *(int *)((int)local_29c + iVar10 + 0xa8) << uVar7 | (uVar12 >> 1) >> uVar11;
      uVar12 = uVar12 << uVar7 | (uVar9 >> 1) >> uVar11;
      uVar14 = uVar14 << uVar7;
      iVar10 = -0x3ffe - (uVar18 & 0x7f);
    }
    else {
      iVar10 = (uVar4 >> 0x10) - 0x3fff;
      uVar4 = uVar4 & 0xffff;
    }
    round_f128();
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_150 = local_80;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 result@[???] */
    uStack_14c = uStack_7c;
    uStack_148 = local_78;
    uStack_144 = local_74;
    uVar7 = (local_74 & 0x7fffffff) >> 0x10;
    uVar18 = 0;
                    /* Unresolved local var: u128 mantissa_mask@[???] */
    if (((-1 < (int)local_74) && (0x3ffe < uVar7)) &&
       (uVar18 = 0xffffffff, 0xffffffdf < uVar7 - 0x401f)) {
      local_240[5] = uStack_7c;
      local_240[6] = local_78;
      uStack_224 = local_74 & 0xffff | 0x10000;
      uStack_220 = 0;
      uVar18 = 0x6f - (local_74 >> 0x10);
      local_214 = 0;
      local_218 = 0;
      local_21c = 0;
      local_240[4] = local_80;
      uVar7 = (uVar18 & 0x7f) >> 5;
      uVar18 = uVar18 & 0x1f;
      uVar18 = local_29c[uVar7 + 0x1b] >> uVar18 | (local_29c[uVar7 + 0x1c] << 1) << (uVar18 ^ 0x1f)
      ;
    }
    ldexp__func_48(x,(i32)&local_140);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_98 = CONCAT44(uVar4,uVar12) | 0x3fff000000000000;
    local_a0 = CONCAT44(uVar17,uVar14);
    local_90 = CONCAT44(uStack_13c ^ DAT_00038f50._4_4_,local_140 ^ (uint)DAT_00038f50);
    local_88 = CONCAT44(local_134 ^ DAT_00038f58._4_4_,local_138 ^ (uint)DAT_00038f58);
    add_f128(x,(f128)in_q1);
    add_f128(x,(f128)in_q1);
    uVar19 = local_74;
    uVar11 = local_78;
    uVar9 = uStack_7c;
    uVar7 = local_80;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_98 = CONCAT44(uVar4,uVar12) | 0x3fff000000000000;
    local_a0 = CONCAT44(uVar17,uVar14);
    add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    a_03.lo._0_4_ = &local_130;
    b_04.lo._4_4_ = uVar19;
    b_04.lo._0_4_ = uVar11;
    b_04.hi._0_4_ = local_80;
    b_04.hi._4_4_ = uStack_7c;
    a_03.lo._4_4_ = uStack_7c;
    a_03.hi._4_4_ = uVar9;
    a_03.hi._0_4_ = uVar7;
    __divtf3(a_03,b_04);
    a_04.hi._4_4_ = local_12c;
    a_04.hi._0_4_ = local_130;
    a_04.lo._0_4_ = &local_120;
    b_05.lo._4_4_ = local_124;
    b_05.lo._0_4_ = local_128;
    b_05.hi._0_4_ = local_130;
    b_05.hi._4_4_ = local_12c;
    a_04.lo._4_4_ = local_124;
    __multf3(a_04,b_05);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
    uVar14 = uStack_114 & 0x7fffffff;
    if (uVar14 + 0xc3ff0000 < uVar14 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
      uVar4 = uStack_11c >> 0x1c | uStack_118 << 4;
      uVar12 = uStack_114 << 4 | uStack_118 >> 0x1c;
      uVar14 = uStack_11c & 0xfffffff;
      if (uVar14 < 0x8000000 || 0x8000000 - uVar14 < (uint)(local_120 == 0)) {
        uVar12 = uVar12 + 0x40000000;
        if (local_120 == 0 && uVar14 == 0x8000000) {
          uVar14 = uStack_11c >> 0x1c & 1;
          bVar20 = CARRY4(uVar4,uVar14);
          uVar4 = uVar4 + uVar14;
          uVar12 = uVar12 + bVar20;
        }
      }
      else {
        bVar20 = 0xfffffffe < uVar4;
        uVar4 = uVar4 + 1;
        uVar12 = uVar12 + 0x40000000 + (uint)bVar20;
      }
    }
    else if (uVar14 < 0x7fff0000 ||
             0x7fff0000 - uVar14 <
             (uint)(-uStack_118 < (uint)(-uStack_11c < (uint)(local_120 == 0)))) {
      if (uVar14 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar17 = 0x3c01 - (uVar14 >> 0x10);
        uVar4 = 0;
        uVar12 = 0;
        if (uVar17 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
          local_240[0] = local_120;
          local_240[2] = uStack_118;
          uVar4 = (uVar14 >> 0x10) - 1;
          local_240[3] = uStack_114 & 0xffff | 0x10000;
          local_244 = 0;
          local_248 = 0;
          local_24c = 0;
          local_250 = 0;
          local_240[1] = uStack_11c;
          iVar13 = -(uVar4 >> 3 & 0xc);
          local_29c[0xb] = local_120;
          uVar12 = *(uint *)((int)local_29c + iVar13 + 0x60);
          local_26c = uStack_11c;
          local_264 = local_240[3];
          local_254 = 0;
          local_258 = 0;
          local_25c = 0;
          local_260 = 0;
          uVar14 = *(uint *)((int)local_29c + iVar13 + 100) |
                   *(uint *)((int)local_29c + iVar13 + 0x5c);
          local_268 = uStack_118;
          uVar9 = (uVar17 & 0x7f) >> 5;
          uVar4 = uVar4 & 0x1f;
          uVar17 = uVar17 & 0x1f;
          bVar20 = (uVar14 | uVar12 | *(uint *)((int)local_29c + iVar13 + 0x68)) << uVar4 != 0;
          bVar3 = ((uVar12 | uVar14) >> 1) >> (uVar4 ^ 0x1f) != 0;
          uVar14 = uVar17 ^ 0x1f;
          iVar13 = (local_29c[uVar9 + 0xc] << 1) << uVar14;
          uVar12 = local_29c[uVar9 + 0xd] >> uVar17 | (local_29c[uVar9 + 0xe] << 1) << uVar14;
          uVar14 = local_29c[uVar9 + 0xc] >> uVar17 | (local_29c[uVar9 + 0xd] << 1) << uVar14;
          uVar7 = uVar14 & 0xfffffff;
          uVar14 = uVar14 >> 0x1c;
          uVar4 = uVar14 | uVar12 << 4;
          uVar12 = (local_29c[uVar9 + 0xe] >> uVar17) << 4 | uVar12 >> 0x1c;
          if (uVar7 < 0x8000001 &&
              (uint)((local_29c[uVar9 + 0xb] >> uVar17 != 0 || iVar13 != 0) || (bVar20 || bVar3)) <=
              uVar7 + 0xf8000000) {
            if (((local_29c[uVar9 + 0xb] >> uVar17 != 0 || iVar13 != 0) || (bVar20 || bVar3)) ||
                uVar7 != 0x8000000) goto LAB_00039cf4;
            uVar14 = uVar14 & 1;
            bVar20 = CARRY4(uVar14,uVar4);
            uVar4 = uVar14 + uVar4;
          }
          else {
            bVar20 = 0xfffffffe < uVar4;
            uVar4 = uVar4 + 1;
          }
          uVar12 = uVar12 + bVar20;
        }
      }
      else {
        uVar4 = 0;
        uVar12 = 0x7ff00000;
      }
    }
    else {
      uVar4 = uStack_11c >> 0x1c | uStack_118 << 4;
      uVar12 = (uStack_114 & 0x7fff) << 4 | uStack_118 >> 0x1c | 0x7ff80000;
    }
LAB_00039cf4:
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
    dVar21 = DAT_00039a88 + (double)CONCAT44(uVar12 | uStack_114 & 0x80000000,uVar4) * DAT_00039a80;
    iVar13 = SUB84(dVar21,0);
    uVar14 = (uint)((ulonglong)dVar21 >> 0x20) & 0x7fffffff;
    if (uVar14 - 0x100000 < 0x7fe00000) {
      iVar13 = 0;
      uVar2 = (longlong)dVar21 << 0x1c;
    }
    else if (uVar14 < 0x7ff00000) {
      if (iVar13 == 0 && ((ulonglong)dVar21 & 0x7fffffff00000000) == 0) {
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
        local_29c[8] = uVar14;
        if (((ulonglong)dVar21 & 0x7fffffff00000000) != 0) {
          iVar6 = LZCOUNT(uVar14);
        }
        local_29c[7] = iVar13;
        uVar14 = iVar6 + 0x31U & 0x1f;
        iVar6 = -(iVar6 + 0x31U >> 3 & 0xc);
        uVar4 = *(uint *)((int)local_29c + iVar6 + 0x1c);
        iVar13 = uVar4 << uVar14;
        uVar2 = (ulonglong)
                (*(int *)((int)local_29c + iVar6 + 0x20) << uVar14 | (uVar4 >> 1) >> (uVar14 ^ 0x1f)
                );
      }
    }
    else {
      iVar13 = 0;
      uVar2 = (longlong)dVar21 << 0x1c;
    }
    a_13.lo._4_4_ = (undefined4)uVar2;
    b_14.lo._4_4_ = uStack_114;
    b_14.lo._0_4_ = uStack_118;
    b_14.hi._0_4_ = iVar13;
    b_14.hi._4_4_ = a_13.lo._4_4_;
    a_13.lo._0_4_ = &local_110;
    a_13.hi._4_4_ = uStack_11c;
    a_13.hi._0_4_ = local_120;
    __multf3(a_13,b_14);
    local_90 = local_110;
    local_88 = uStack_108;
    local_a0 = DAT_0003a260;
    local_98 = DAT_0003a268;
    add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    b_15.lo._4_4_ = uStack_114;
    b_15.lo._0_4_ = uStack_118;
    b_15.hi._0_4_ = local_80;
    b_15.hi._4_4_ = uStack_7c;
    a_14.lo._4_4_ = uStack_7c;
    a_14.lo._0_4_ = &local_100;
    a_14.hi._4_4_ = uStack_11c;
    a_14.hi._0_4_ = local_120;
    __multf3(a_14,b_15);
    local_a0 = DAT_0003a270;
    local_98 = DAT_0003a278;
    add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    b_16.lo._4_4_ = uStack_114;
    b_16.lo._0_4_ = uStack_118;
    b_16.hi._0_4_ = local_80;
    b_16.hi._4_4_ = uStack_7c;
    a_15.lo._4_4_ = uStack_7c;
    a_15.lo._0_4_ = &local_f0;
    a_15.hi._4_4_ = uStack_11c;
    a_15.hi._0_4_ = local_120;
    __multf3(a_15,b_16);
    local_a0 = DAT_0003a280;
    local_98 = DAT_0003a288;
    add_f128(x,(f128)in_q1);
    uVar4 = uStack_7c;
    uVar14 = local_80;
    a_16.lo._0_4_ = &local_e0;
    b_17.lo._4_4_ = local_124;
    b_17.lo._0_4_ = local_128;
    b_17.hi._0_4_ = local_120;
    b_17.hi._4_4_ = uStack_11c;
    a_16.lo._4_4_ = local_120;
    a_16.hi._4_4_ = local_12c;
    a_16.hi._0_4_ = local_130;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    __multf3(a_16,b_17);
    b_18.lo._4_4_ = local_d4;
    b_18.lo._0_4_ = local_d8;
    b_18.hi._0_4_ = uVar14;
    b_18.hi._4_4_ = uVar4;
    a_17.lo._4_4_ = local_d4;
    a_17.lo._0_4_ = local_d0;
    a_17.hi = local_e0;
    __multf3(a_17,b_18);
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
    if (iVar10 == 0) {
      uVar12 = 0;
      uVar4 = 0;
      uVar14 = a_17.lo._4_4_;
    }
    else {
      bVar20 = iVar10 < 0;
      if (bVar20) {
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
      uVar14 = 0x70 - (LZCOUNT(iVar10) ^ 0x1fU);
      uVar12 = uVar14 & 0x1f;
      iVar13 = -(uVar14 >> 3 & 0xc);
      auStack_2c0[8] = iVar10;
      uVar14 = *(uint *)((int)local_29c + iVar13 + 4);
      uVar4 = ((*(int *)((int)local_29c + iVar13 + 8) << uVar12 | (uVar14 >> 1) >> (uVar12 ^ 0x1f))
              ^ 0x10000) + (LZCOUNT(iVar10) ^ 0x1fU) * 0x10000 + 0x3fff0000;
      uVar14 = uVar14 << uVar12;
      if (bVar20) {
        uVar4 = uVar4 | 0x80000000;
      }
      uVar12 = uVar14 | (*(uint *)((int)local_29c + iVar13) >> 1) >> (uVar12 ^ 0x1f);
    }
    b_19.lo._4_4_ = uVar4;
    b_19.lo._0_4_ = uVar12;
    b_19.hi = 0;
    a_18.lo._4_4_ = uVar14;
    a_18.lo._0_4_ = local_c0;
    a_18.hi = 0;
    __multf3(a_18,b_19);
    puVar16 = &local_80;
    iVar10 = DAT_0003abd0 + 0x3a0d0 + uVar18 * 0x20;
    local_90 = *(undefined8 *)(iVar10 + -0xfb0);
    local_88 = *(undefined8 *)(iVar10 + -0xfa8);
    add_f128(x,(f128)in_q1);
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
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 bAbs@[???] */
    uVar14 = uVar4 & 0x7fffffff;
    if (uVar14 < 0x7fff0000 || 0x7fff0000 - uVar14 < (uint)(uVar12 == 0)) {
      if (uVar12 != 0 || uVar14 != 0x7fff0000) {
        uVar4 = (int)uVar4 >> 0x1f & 0x80000000;
        if (uVar12 == 0 && uVar14 == 0) {
          puVar5 = (uint *)&local_88;
          uVar12 = 0;
          puVar16 = (uint *)&local_90;
        }
        else {
          puVar5 = &local_78;
          uVar12 = 0;
        }
        goto LAB_0003a160;
      }
      puVar16 = (uint *)(DAT_0003abd4 + 0x3a154);
    }
    else {
      puVar5 = (uint *)&local_98;
      uVar4 = uVar4 | 0x8000;
      puVar16 = (uint *)&local_a0;
LAB_0003a160:
      *puVar5 = uVar12;
      puVar5[1] = uVar4;
    }
    local_98 = *(ulonglong *)(puVar16 + 2);
    local_90 = *(undefined8 *)(iVar10 + -4000);
    local_88 = *(undefined8 *)(iVar10 + -0xf98);
    local_a0 = 0;
    add_f128(x,(f128)in_q1);
    b_20.lo._4_4_ = local_124;
    b_20.lo._0_4_ = local_128;
    b_20.hi._0_4_ = 0xfda0d23a;
    b_20.hi._4_4_ = 0xe1777d0f;
    a_19.lo._4_4_ = 0x7652b82f;
    a_19.lo._0_4_ = &local_b0;
    a_19.hi._4_4_ = local_12c;
    a_19.hi._0_4_ = local_130;
    __multf3(a_19,b_20);
    add_f128(x,(f128)in_q1);
    local_a0 = local_b0;
    local_98 = uStack_a8;
    add_f128(x,(f128)in_q1);
    add_f128(x,(f128)in_q1);
    goto LAB_0003aad0;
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
  local_90 = DAT_00038f30;
  local_88 = DAT_00038f38;
  add_f128(x,(f128)in_q1);
  uVar17 = local_74;
  uVar12 = local_78;
  uVar4 = uStack_7c;
  uVar14 = local_80;
  local_a0 = DAT_00038f40;
  local_98 = DAT_00038f48;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a.lo._0_4_ = &local_1e0;
  b.hi._0_4_ = local_80;
  b.lo = 0x3fff000000000000;
  b.hi._4_4_ = uStack_7c;
  a.lo._4_4_ = uStack_7c;
  a.hi = 0;
  __divtf3(a,b);
  b_00.hi._0_4_ = uVar14;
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
  uVar18 = local_1a4 & 0x7fffffff;
  if (uVar18 + 0xc3ff0000 < uVar18 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar7 = local_1ac >> 0x1c | local_1a8 << 4;
    uVar9 = local_1a4 << 4 | local_1a8 >> 0x1c;
    uVar18 = local_1ac & 0xfffffff;
    if (uVar18 < 0x8000000 || 0x8000000 - uVar18 < (uint)(local_1b0 == 0)) {
      uVar9 = uVar9 + 0x40000000;
      if (local_1b0 == 0 && uVar18 == 0x8000000) {
        uVar18 = local_1ac >> 0x1c & 1;
        bVar20 = CARRY4(uVar7,uVar18);
        uVar7 = uVar7 + uVar18;
        goto LAB_000393c4;
      }
    }
    else {
      bVar20 = 0xfffffffe < uVar7;
      uVar7 = uVar7 + 1;
      uVar9 = uVar9 + 0x40000000 + (uint)bVar20;
    }
  }
  else if (uVar18 < 0x7fff0000 ||
           0x7fff0000 - uVar18 < (uint)(-local_1a8 < (uint)(-local_1ac < (uint)(local_1b0 == 0)))) {
    if (uVar18 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar11 = 0x3c01 - (uVar18 >> 0x10);
      uVar7 = 0;
      uVar9 = 0;
      if (uVar11 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar7 = (uVar18 >> 0x10) - 1;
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
        uVar18 = *(uint *)((int)local_3c0 + iVar10 + 0x108) |
                 *(uint *)((int)local_3c0 + iVar10 + 0x100);
        local_2ec = local_1ac;
        local_2e8 = local_1a8;
        uVar15 = (uVar11 & 0x7f) >> 5;
        uVar7 = uVar7 & 0x1f;
        uVar11 = uVar11 & 0x1f;
        bVar20 = (uVar18 | uVar9 | *(uint *)((int)local_3c0 + iVar10 + 0x10c)) << uVar7 != 0 ||
                 ((uVar9 | uVar18) >> 1) >> (uVar7 ^ 0x1f) != 0;
        uVar18 = uVar11 ^ 0x1f;
        iVar10 = (local_3c0[uVar15 + 0x35] << 1) << uVar18;
        uVar9 = local_3c0[uVar15 + 0x36] >> uVar11 | (local_3c0[uVar15 + 0x37] << 1) << uVar18;
        uVar18 = local_3c0[uVar15 + 0x35] >> uVar11 | (local_3c0[uVar15 + 0x36] << 1) << uVar18;
        uVar19 = uVar18 & 0xfffffff;
        uVar18 = uVar18 >> 0x1c;
        uVar7 = uVar18 | uVar9 << 4;
        uVar9 = (local_3c0[uVar15 + 0x37] >> uVar11) << 4 | uVar9 >> 0x1c;
        if (uVar19 < 0x8000001 &&
            (uint)((local_3c0[uVar15 + 0x34] >> uVar11 != 0 || iVar10 != 0) || bVar20) <=
            uVar19 + 0xf8000000) {
          if (((local_3c0[uVar15 + 0x34] >> uVar11 != 0 || iVar10 != 0) || bVar20) ||
              uVar19 != 0x8000000) goto LAB_00039540;
          uVar18 = uVar18 & 1;
          bVar20 = CARRY4(uVar18,uVar7);
          uVar7 = uVar18 + uVar7;
        }
        else {
          bVar20 = 0xfffffffe < uVar7;
          uVar7 = uVar7 + 1;
        }
LAB_000393c4:
        uVar9 = uVar9 + bVar20;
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
LAB_00039540:
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  dVar21 = (double)CONCAT44(uVar9 | local_1a4 & 0x80000000,uVar7);
  dVar21 = DAT_00039930 + (DAT_00039928 + dVar21 * DAT_00039920) * dVar21;
  iVar10 = SUB84(dVar21,0);
  uVar18 = (uint)((ulonglong)dVar21 >> 0x20) & 0x7fffffff;
  if ((uVar18 - 0x100000 < 0x7fe00000) || (0x7fefffff < uVar18)) {
    uVar2 = (longlong)dVar21 << 0x1c;
    iVar10 = 0;
  }
  else if (iVar10 == 0 && ((ulonglong)dVar21 & 0x7fffffff00000000) == 0) {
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
    auStack_320[9] = uVar18;
    if (((ulonglong)dVar21 & 0x7fffffff00000000) != 0) {
      iVar13 = LZCOUNT(uVar18);
    }
    auStack_320[8] = iVar10;
    uVar18 = iVar13 + 0x31U & 0x1f;
    iVar10 = -(iVar13 + 0x31U >> 3 & 0xc);
    uVar7 = *(uint *)((int)local_3c0 + iVar10 + 0xc0);
    uVar2 = (ulonglong)
            (*(int *)((int)local_3c0 + iVar10 + 0xc4) << uVar18 | (uVar7 >> 1) >> (uVar18 ^ 0x1f));
    iVar10 = uVar7 << uVar18;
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
  local_a0 = DAT_00039940;
  local_98 = DAT_00039948;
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
  local_a0 = DAT_00039950;
  local_98 = DAT_00039958;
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
  local_a0 = DAT_00039960;
  local_98 = DAT_00039968;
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
  local_90 = local_160;
  local_88 = uStack_158;
  local_a0 = DAT_00039970;
  local_98 = DAT_00039978;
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
  local_a0 = DAT_00039980;
  local_98 = DAT_00039988;
  add_f128(x,(f128)in_q1);
  uVar7 = uStack_7c;
  uVar18 = local_80;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_10.lo._0_4_ = &local_140;
  b_11.lo._4_4_ = local_194;
  b_11.lo._0_4_ = local_198;
  b_11.hi._0_4_ = 0x522bc421;
  b_11.hi._4_4_ = 0xd749fc15;
  a_10.lo._4_4_ = 0x9dc3a03f;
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
  b_13.hi._0_4_ = uVar18;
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
  uVar18 = uVar17 & 0x7fffffff;
  if (uVar18 + 0xc3ff0000 < uVar18 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar18 = uVar4 & 0xfffffff;
    uVar7 = uVar4 >> 0x1c | uVar12 << 4;
    uVar11 = uVar17 << 4 | uVar12 >> 0x1c;
    if (uVar18 < 0x8000000 || 0x8000000 - uVar18 < (uint)(uVar14 == 0)) {
      uVar11 = uVar11 + 0x40000000;
      if (uVar14 == 0 && uVar18 == 0x8000000) {
        uVar14 = uVar4 >> 0x1c & 1;
        bVar20 = CARRY4(uVar7,uVar14);
        uVar7 = uVar7 + uVar14;
        uVar11 = uVar11 + bVar20;
      }
    }
    else {
      bVar20 = 0xfffffffe < uVar7;
      uVar7 = uVar7 + 1;
      uVar11 = uVar11 + 0x40000000 + (uint)bVar20;
    }
  }
  else if (uVar18 < 0x7fff0000 ||
           0x7fff0000 - uVar18 < (uint)(-uVar12 < (uint)(-uVar4 < (uint)(uVar14 == 0)))) {
    if (uVar18 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar9 = 0x3c01 - (uVar18 >> 0x10);
      uVar7 = 0;
      uVar11 = 0;
      if (uVar9 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar18 = (uVar18 >> 0x10) - 1;
        local_324 = 0;
        auStack_320[0] = uVar14;
        auStack_320[1] = uVar4;
        auStack_320[3] = uVar17 & 0xffff | 0x10000;
        local_328 = 0;
        local_32c = 0;
        uVar7 = uVar18 & 0x1f;
        local_330 = 0;
        auStack_320[2] = uVar12;
        iVar10 = -(uVar18 >> 3 & 0xc);
        auStack_380[0xc] = uVar14;
        uVar18 = *(uint *)((int)local_3c0 + iVar10 + 0xa4);
        local_334 = 0;
        local_338 = 0;
        local_33c = 0;
        local_340 = 0;
        uVar14 = *(uint *)((int)local_3c0 + iVar10 + 0xa8) |
                 *(uint *)((int)local_3c0 + iVar10 + 0xa0);
        local_344 = auStack_320[3];
        auStack_380[0xd] = uVar4;
        auStack_380[0xe] = uVar12;
        uVar19 = (uVar9 & 0x7f) >> 5;
        bVar20 = (uVar14 | uVar18 | *(uint *)((int)local_3c0 + iVar10 + 0xac)) << uVar7 != 0;
        bVar3 = ((uVar18 | uVar14) >> 1) >> (uVar7 ^ 0x1f) != 0;
        uVar9 = uVar9 & 0x1f;
        uVar14 = uVar9 ^ 0x1f;
        iVar10 = (local_3c0[uVar19 + 0x1d] << 1) << uVar14;
        uVar4 = local_3c0[uVar19 + 0x1e] >> uVar9 | (local_3c0[uVar19 + 0x1f] << 1) << uVar14;
        uVar12 = local_3c0[uVar19 + 0x1d] >> uVar9 | (local_3c0[uVar19 + 0x1e] << 1) << uVar14;
        uVar14 = uVar12 >> 0x1c;
        uVar7 = uVar14 | uVar4 << 4;
        uVar11 = (local_3c0[uVar19 + 0x1f] >> uVar9) << 4 | uVar4 >> 0x1c;
        uVar12 = uVar12 & 0xfffffff;
        if (uVar12 < 0x8000001 &&
            (uint)((local_3c0[uVar19 + 0x1c] >> uVar9 != 0 || iVar10 != 0) || (bVar20 || bVar3)) <=
            uVar12 + 0xf8000000) {
          if (((local_3c0[uVar19 + 0x1c] >> uVar9 != 0 || iVar10 != 0) || (bVar20 || bVar3)) ||
              uVar12 != 0x8000000) goto LAB_0003a2b8;
          uVar14 = uVar14 & 1;
          bVar20 = CARRY4(uVar14,uVar7);
          uVar7 = uVar14 + uVar7;
        }
        else {
          bVar20 = 0xfffffffe < uVar7;
          uVar7 = uVar7 + 1;
        }
        uVar11 = uVar11 + bVar20;
      }
    }
    else {
      uVar7 = 0;
      uVar11 = 0x7ff00000;
    }
  }
  else {
    uVar7 = uVar4 >> 0x1c | uVar12 << 4;
    uVar11 = (uVar17 & 0x7fff) << 4 | uVar12 >> 0x1c | 0x7ff80000;
  }
LAB_0003a2b8:
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  uVar14 = uVar11 & 0x7fffffff;
  if (uVar14 - 0x100000 < 0x7fe00000) {
    uVar4 = uVar7 >> 4 | uVar11 << 0x1c;
    uVar14 = (uVar14 >> 4) + 0x3c000000;
LAB_0003a310:
    uVar7 = uVar7 << 0x1c;
    iVar10 = 0;
  }
  else {
    if (0x7fefffff < uVar14) {
      uVar4 = uVar7 >> 4 | uVar11 << 0x1c;
      uVar14 = uVar14 >> 4 | 0x7fff0000;
      goto LAB_0003a310;
    }
    if (uVar7 == 0 && uVar14 == 0) {
      iVar10 = 0;
      uVar7 = 0;
      uVar4 = 0;
      uVar14 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      auStack_380[8] = uVar7;
      iVar13 = LZCOUNT(uVar7) + 0x20;
      if (uVar14 != 0) {
        iVar13 = LZCOUNT(uVar14);
      }
      auStack_380[0xb] = 0;
      auStack_380[10] = 0;
      auStack_380[7] = 0;
      auStack_380[6] = 0;
      auStack_380[5] = 0;
      auStack_380[4] = 0;
      auStack_380[9] = uVar14;
      uVar14 = iVar13 + 0x31U & 0x1f;
      uVar18 = uVar14 ^ 0x1f;
      iVar6 = -(iVar13 + 0x31U >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_3c0 + iVar6 + 0x60);
      uVar12 = *(uint *)((int)local_3c0 + iVar6 + 100);
      uVar9 = *(uint *)((int)local_3c0 + iVar6 + 0x68);
      iVar10 = uVar4 << uVar14;
      uVar7 = uVar12 << uVar14 | (uVar4 >> 1) >> uVar18;
      uVar4 = uVar9 << uVar14 | (uVar12 >> 1) >> uVar18;
      uVar14 = (*(int *)((int)local_3c0 + iVar6 + 0x6c) << uVar14 | (uVar9 >> 1) >> uVar18) ^
               0x10000 | (0x3c01 - (iVar13 + 0x75U & 0x7f)) * 0x10000;
    }
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_88 = CONCAT44(uVar14 | uVar11 & 0x80000000 | uVar17 & 0x80000000,uVar4) ^ 0x8000000000000000
  ;
  local_90 = CONCAT44(uVar7,iVar10);
  add_f128(x,(f128)in_q1);
  uVar4 = uStack_7c;
  uVar14 = local_80;
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
  uVar12 = local_1b4 & 0x7fffffff;
  if (uVar12 + 0xc3ff0000 < uVar12 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar12 = uStack_1bc & 0xfffffff;
    uVar17 = uStack_1bc >> 0x1c | uStack_1b8 << 4;
    uVar18 = local_1b4 << 4 | uStack_1b8 >> 0x1c;
    if (uVar12 < 0x8000000 || 0x8000000 - uVar12 < (uint)(local_1c0 == 0)) {
      uVar18 = uVar18 + 0x40000000;
      if (local_1c0 == 0 && uVar12 == 0x8000000) {
        uVar12 = uStack_1bc >> 0x1c & 1;
        bVar20 = CARRY4(uVar17,uVar12);
        uVar17 = uVar17 + uVar12;
        uVar18 = uVar18 + bVar20;
      }
    }
    else {
      bVar20 = 0xfffffffe < uVar17;
      uVar17 = uVar17 + 1;
      uVar18 = uVar18 + 0x40000000 + (uint)bVar20;
    }
  }
  else if (uVar12 < 0x7fff0000 ||
           0x7fff0000 - uVar12 < (uint)(-uStack_1b8 < (uint)(-uStack_1bc < (uint)(local_1c0 == 0))))
  {
    if (uVar12 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar9 = 0x3c01 - (uVar12 >> 0x10);
      uVar17 = 0;
      uVar18 = 0;
      if (uVar9 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar12 = (uVar12 >> 0x10) - 1;
        local_384 = 0;
        auStack_380[0] = local_1c0;
        auStack_380[1] = uStack_1bc;
        auStack_380[3] = local_1b4 & 0xffff | 0x10000;
        local_388 = 0;
        local_38c = 0;
        uVar17 = uVar12 & 0x1f;
        local_390 = 0;
        auStack_380[2] = uStack_1b8;
        iVar13 = -(uVar12 >> 3 & 0xc);
        local_3c0[4] = local_1c0;
        uVar18 = *(uint *)((int)local_3c0 + iVar13 + 0x44);
        local_394 = 0;
        local_398 = 0;
        local_39c = 0;
        local_3a0 = 0;
        uVar12 = *(uint *)((int)local_3c0 + iVar13 + 0x48) |
                 *(uint *)((int)local_3c0 + iVar13 + 0x40);
        local_3a4 = auStack_380[3];
        local_3c0[5] = uStack_1bc;
        local_3c0[6] = uStack_1b8;
        uVar19 = (uVar9 & 0x7f) >> 5;
        bVar20 = (uVar12 | uVar18 | *(uint *)((int)local_3c0 + iVar13 + 0x4c)) << uVar17 != 0;
        bVar3 = ((uVar18 | uVar12) >> 1) >> (uVar17 ^ 0x1f) != 0;
        uVar9 = uVar9 & 0x1f;
        uVar12 = uVar9 ^ 0x1f;
        iVar13 = (local_3c0[uVar19 + 5] << 1) << uVar12;
        uVar17 = local_3c0[uVar19 + 6] >> uVar9 | (local_3c0[uVar19 + 7] << 1) << uVar12;
        uVar11 = local_3c0[uVar19 + 5] >> uVar9 | (local_3c0[uVar19 + 6] << 1) << uVar12;
        uVar12 = uVar11 >> 0x1c;
        uVar18 = (local_3c0[uVar19 + 7] >> uVar9) << 4 | uVar17 >> 0x1c;
        uVar17 = uVar12 | uVar17 << 4;
        uVar11 = uVar11 & 0xfffffff;
        if (uVar11 < 0x8000001 &&
            (uint)((local_3c0[uVar19 + 4] >> uVar9 != 0 || iVar13 != 0) || (bVar20 || bVar3)) <=
            uVar11 + 0xf8000000) {
          if (((local_3c0[uVar19 + 4] >> uVar9 != 0 || iVar13 != 0) || (bVar20 || bVar3)) ||
              uVar11 != 0x8000000) goto LAB_0003a6b0;
          uVar12 = uVar12 & 1;
          bVar20 = CARRY4(uVar12,uVar17);
          uVar17 = uVar12 + uVar17;
        }
        else {
          bVar20 = 0xfffffffe < uVar17;
          uVar17 = uVar17 + 1;
        }
        uVar18 = uVar18 + bVar20;
      }
    }
    else {
      uVar17 = 0;
      uVar18 = 0x7ff00000;
    }
  }
  else {
    uVar17 = uStack_1bc >> 0x1c | uStack_1b8 << 4;
    uVar18 = (local_1b4 & 0x7fff) << 4 | uStack_1b8 >> 0x1c | 0x7ff80000;
  }
LAB_0003a6b0:
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  uVar12 = uVar18 & 0x7fffffff;
  if (uVar12 - 0x100000 < 0x7fe00000) {
    uVar9 = uVar17 >> 4 | uVar18 << 0x1c;
    uVar12 = (uVar12 >> 4) + 0x3c000000;
LAB_0003a714:
    uVar17 = uVar17 << 0x1c;
    iVar13 = 0;
  }
  else {
    if (0x7fefffff < uVar12) {
      uVar12 = uVar12 >> 4 | 0x7fff0000;
      uVar9 = uVar17 >> 4 | uVar18 << 0x1c;
      goto LAB_0003a714;
    }
    if (uVar17 == 0 && uVar12 == 0) {
      iVar13 = 0;
      uVar17 = 0;
      uVar9 = 0;
      uVar12 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      local_3c0[0] = uVar17;
      iVar6 = LZCOUNT(uVar17) + 0x20;
      if (uVar12 != 0) {
        iVar6 = LZCOUNT(uVar12);
      }
      local_3c0[1] = uVar12;
      local_3c0[3] = 0;
      uVar11 = iVar6 + 0x31U & 0x1f;
      local_3c0[2] = 0;
      uVar12 = uVar11 ^ 0x1f;
      iVar1 = -(iVar6 + 0x31U >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_3c0 + iVar1 + 4);
      uVar19 = *(uint *)((int)local_3c0 + iVar1 + 8);
      uVar17 = uVar9 << uVar11 | (*(uint *)((int)local_3c0 + iVar1) >> 1) >> uVar12;
      uVar9 = uVar19 << uVar11 | (uVar9 >> 1) >> uVar12;
      iVar13 = *(uint *)((int)local_3c0 + iVar1) << uVar11;
      uVar12 = (*(int *)((int)local_3c0 + iVar1 + 0xc) << uVar11 | (uVar19 >> 1) >> uVar12) ^
               0x10000 | (0x3c01 - (iVar6 + 0x75U & 0x7f)) * 0x10000;
    }
  }
  uVar12 = uVar12 | uVar18 & 0x80000000 | local_1b4 & 0x80000000;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_88 = CONCAT44(uVar12,uVar9) ^ 0x8000000000000000;
  local_90 = CONCAT44(uVar17,iVar13);
  add_f128(x,(f128)in_q1);
  b_21.hi._0_4_ = local_80;
  b_21.lo = 0x4000000000000000;
  b_21.hi._4_4_ = uStack_7c;
  a_20.lo._4_4_ = uStack_7c;
  a_20.lo._0_4_ = &local_110;
  a_20.hi = 0;
  __multf3(a_20,b_21);
  b_22.lo._4_4_ = uVar12;
  b_22.lo._0_4_ = uVar9;
  b_22.hi._0_4_ = iVar10;
  b_22.hi._4_4_ = uVar7;
  a_21.lo._4_4_ = a_20.lo._4_4_;
  a_21.lo._0_4_ = &local_100;
  a_21.hi._4_4_ = uVar17;
  a_21.hi._0_4_ = iVar13;
  __multf3(a_21,b_22);
  uVar19 = DAT_0003abc8._4_4_;
  uVar11 = (uint)DAT_0003abc8;
  uVar7 = DAT_0003abc0._4_4_;
  uVar18 = (uint)DAT_0003abc0;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_a0 = local_110;
  local_98 = uStack_108;
  local_90 = CONCAT44(uStack_fc ^ DAT_0003abc0._4_4_,local_100 ^ (uint)DAT_0003abc0);
  local_88 = CONCAT44(uStack_f4 ^ DAT_0003abc8._4_4_,uStack_f8 ^ (uint)DAT_0003abc8);
  add_f128(x,(f128)in_q1);
  b_23.lo._4_4_ = uVar12;
  b_23.lo._0_4_ = uVar9;
  b_23.hi._0_4_ = uVar14;
  b_23.hi._4_4_ = uVar4;
  a_22.lo._4_4_ = extraout_r1;
  a_22.lo._0_4_ = &local_f0;
  a_22.hi._4_4_ = uVar17;
  a_22.hi._0_4_ = iVar13;
  __multf3(a_22,b_23);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_90 = CONCAT44(uStack_ec ^ uVar7,local_f0 ^ uVar18);
  local_88 = CONCAT44(uStack_e4 ^ uVar19,uStack_e8 ^ uVar11);
  add_f128(x,(f128)in_q1);
  a_23.hi._4_4_ = uStack_7c;
  a_23.hi._0_4_ = local_80;
  a_23.lo._0_4_ = &local_e0;
  b_24.lo._4_4_ = local_74;
  b_24.lo._0_4_ = local_78;
  b_24.hi._0_4_ = local_1e0;
  b_24.hi._4_4_ = uStack_1dc;
  a_23.lo._4_4_ = local_74;
  __multf3(a_23,b_24);
  a_24.lo._0_4_ = local_d0;
  b_25.lo._4_4_ = uVar12;
  b_25.lo._0_4_ = uVar9;
  b_25.hi._0_4_ = 0;
  b_25.hi._4_4_ = 0xe0000000;
  a_24.lo._4_4_ = 0x3fff7154;
  a_24.hi._4_4_ = uVar17;
  a_24.hi._0_4_ = iVar13;
  __multf3(a_24,b_25);
  b_26.lo._4_4_ = local_d4;
  b_26.lo._0_4_ = local_d8;
  b_26.hi._0_4_ = 0;
  b_26.hi._4_4_ = 0xe0000000;
  a_25.lo._4_4_ = a_24.lo._4_4_;
  a_25.lo._0_4_ = local_c0;
  a_25.hi = local_e0;
  __multf3(a_25,b_26);
  b_27.lo._4_4_ = local_1b4;
  b_27.lo._0_4_ = uStack_1b8;
  b_27.hi._0_4_ = 0xaef551bb;
  b_27.hi._4_4_ = 0x3a7d11d6;
  a_26.lo._4_4_ = 0xffda0d2;
  a_26.lo._0_4_ = &local_b0;
  a_26.hi._4_4_ = uStack_1bc;
  a_26.hi._0_4_ = local_1c0;
  __multf3(a_26,b_27);
  local_90 = local_b0;
  local_88 = uStack_a8;
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_90 = CONCAT44(uStack_7c ^ uVar7,local_80 ^ uVar18);
  local_88 = CONCAT44(local_74 ^ uVar19,local_78 ^ uVar11);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
LAB_0003aad0:
  *in_r0 = local_80;
  in_r0[1] = uStack_7c;
  in_r0[2] = local_78;
  in_r0[3] = local_74;
  return;
}

