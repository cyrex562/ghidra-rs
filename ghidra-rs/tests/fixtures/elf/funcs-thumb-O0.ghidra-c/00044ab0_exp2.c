
void exp2(f128 x)

{
  uint uVar1;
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
  u64 uVar3;
  u64 uVar4;
  u64 uVar5;
  bool bVar6;
  uint *in_r0;
  uint uVar7;
  undefined1 *puVar8;
  uint uVar9;
  ulonglong *puVar10;
  u64 *in_r1;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint *puVar16;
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
  uint local_1b0 [5];
  uint local_19c;
  uint local_198;
  uint local_194;
  undefined4 local_190;
  undefined4 local_18c;
  undefined4 local_188;
  undefined4 local_184;
  undefined4 local_180;
  undefined4 local_17c;
  undefined4 local_178;
  undefined4 local_174;
  uint auStack_170 [7];
  uint local_154;
  undefined4 local_150;
  undefined4 local_14c;
  undefined4 local_148;
  undefined4 local_144;
  uint local_140;
  uint uStack_13c;
  uint uStack_138;
  uint uStack_134;
  undefined1 local_130 [16];
  undefined1 local_120 [8];
  undefined4 uStack_118;
  undefined4 uStack_114;
  undefined4 local_110;
  undefined4 local_10c;
  undefined4 local_108;
  undefined4 local_104;
  u64 local_100;
  ulonglong uStack_f8;
  u64 local_f0;
  ulonglong uStack_e8;
  u64 local_e0;
  ulonglong uStack_d8;
  undefined1 local_d0 [16];
  undefined1 local_c0 [16];
  undefined1 local_b0 [16];
  u64 local_a0;
  ulonglong uStack_98;
  u64 local_90;
  undefined8 local_88;
  undefined8 local_80;
  ulonglong local_78;
  undefined8 local_70;
  uint local_68;
  uint local_64;
  
  uVar7 = *(uint *)((int)in_r1 + 0xc);
  uVar14 = (uint)*in_r1;
  uVar12 = *(uint *)((int)in_r1 + 4);
  local_80 = *in_r1;
  puVar10 = in_r1 + 1;
  uVar11 = (uint)*puVar10;
  local_78 = *puVar10;
  uVar18 = uVar7 & 0x7fffffff;
  if ((~uVar7 & 0x7fff0000) == 0) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
    if (uVar18 < 0x7fff0000 ||
        0x7fff0000 - uVar18 < (uint)(-uVar11 < (uint)(-uVar12 < (uint)(uVar14 == 0)))) {
      if ((int)uVar7 < 0) {
        in_r1 = (u64 *)__anon_1006639106;
      }
      local_70._0_4_ = (uint)*in_r1;
      local_70._4_4_ = *(uint *)((int)in_r1 + 4);
      local_68 = (uint)in_r1[1];
      local_64 = *(uint *)((int)in_r1 + 0xc);
      goto LAB_00044bc4;
    }
    puVar8 = __anon_1006639909;
LAB_00044bc0:
    local_70._0_4_ = *(uint *)puVar8;
    local_70._4_4_ = *(uint *)((int)puVar8 + 4);
    local_68 = *(uint *)((int)puVar8 + 8);
    local_64 = *(uint *)((int)puVar8 + 0xc);
LAB_00044bc4:
    *in_r0 = (uint)local_70;
    in_r0[1] = local_70._4_4_;
    in_r0[2] = local_68;
    in_r0[3] = local_64;
    return;
  }
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  if (uVar18 < 0x7fff0000 ||
      0x7fff0000 - uVar18 < (uint)(-uVar11 < (uint)(-uVar12 < (uint)(uVar14 == 0)))) {
    if ((0x400d099f < uVar18) &&
       ((uVar14 != 0 || uVar11 != 0) || (uVar12 != 0 || uVar18 != 0x400d09a0))) {
      if ((int)uVar7 < 0) {
        local_70._0_4_ = 0;
        local_70._4_4_ = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
        local_68 = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
        local_64 = *(uint *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
        goto LAB_00044bc4;
      }
      puVar8 = __anon_1006639294;
      goto LAB_00044bc0;
    }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
    if (uVar18 < 0x3f8d7155 &&
        (uint)(0x7652b82f < uVar11 ||
              uVar11 + 0x89ad47d1 <
              (uint)(0xe1777d0f < uVar12 || uVar12 + 0x1e8882f1 < (uint)(0xfda0d239 < uVar14))) <=
        uVar18 + 0xc0728eac) {
      puVar16 = (uint *)&__anon_1006648210;
    }
    else {
      puVar16 = (uint *)&__anon_1006648211;
      if ((uVar14 == 0xfda0d23a && uVar11 == 0x7652b82f) &&
          (uVar12 == 0xe1777d0f && uVar18 == 0x3f8d7154)) {
        puVar16 = (uint *)&__anon_1006648208;
      }
    }
  }
  else {
    puVar16 = (uint *)&__anon_1006648206;
  }
  if ((~*puVar16 & 0x80000000) == 0 && (~puVar16[1] & 1) == 0) {
    local_90 = 0;
    local_88 = 0x3fff000000000000;
    add_f128(x,(f128)in_q1);
    goto LAB_00044bc4;
  }
                    /* Unresolved local var: f128 n@[???]
                       Unresolved local var: i32 ni@[???]
                       Unresolved local var: i32 n2@[???]
                       Unresolved local var: i32 n1@[???]
                       Unresolved local var: i32 m@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: f128 r_lo@[???]
                       Unresolved local var: f128 pr@[???] */
  a.lo._0_4_ = local_130;
  b.hi = 0;
  b.lo = *puVar10;
  a.lo._4_4_ = 0x40050000;
  a.hi = *in_r1;
  __multf3(a,b);
  round_f128();
  uVar18 = local_64;
  uVar11 = local_68;
  uVar12 = local_70._4_4_;
  uVar14 = (uint)local_70;
  a_00.hi._4_4_ = local_70._4_4_;
  a_00.hi._0_4_ = (uint)local_70;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 result@[???] */
  uVar9 = (local_64 & 0x7fffffff) >> 0x10;
  uVar7 = 0;
  if (0x3ffe < uVar9) {
    if (uVar9 - 0x401e < 0xffffffe0 || uVar9 == 0x3ffe) {
      uVar7 = (int)local_64 >> 0x1f ^ 0x7fffffff;
    }
    else {
      uVar7 = 0x6f - (local_64 >> 0x10);
      local_144 = 0;
      local_148 = 0;
      local_14c = 0;
      local_150 = 0;
      auStack_170[4] = (uint)local_70;
      auStack_170[5] = local_70._4_4_;
      auStack_170[6] = local_68;
      local_154 = local_64 & 0xffff | 0x10000;
      uVar9 = (uVar7 & 0x7f) >> 5;
      uVar7 = uVar7 & 0x1f;
      uVar7 = local_1b0[uVar9 + 0x14] >> uVar7 | (local_1b0[uVar9 + 0x15] << 1) << (uVar7 ^ 0x1f);
      if (0x7fffffff < local_64) {
        uVar7 = -uVar7;
      }
    }
  }
  b_00.lo._4_4_ = local_64;
  b_00.lo._0_4_ = local_68;
  b_00.hi = 0;
  a_00.lo._4_4_ = uVar7;
  a_00.lo._0_4_ = local_120;
  __multf3(a_00,b_00);
  puVar8 = (undefined1 *)&local_70;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_90 = *in_r1;
  local_88 = in_r1[1];
  local_78 = CONCAT44(uStack_114,uStack_118) ^ 0x8000000000000000;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 typeWidth@[???]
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
                       Unresolved local var: u128 bAbs@[???] */
  uVar7 = uVar18 & 0x7fffffff;
  if (uVar7 < 0x7fff0000 ||
      0x7fff0000 - uVar7 < (uint)(-uVar11 < (uint)(-uVar12 < (uint)(uVar14 == 0)))) {
    if ((uVar14 != 0 || uVar11 != 0) || (uVar12 != 0 || uVar7 != 0x7fff0000)) {
      uVar18 = uVar18 & 0x80000000;
      if ((uVar14 == 0 && uVar11 == 0) && (uVar12 == 0 && uVar7 == 0)) {
        puVar10 = &local_78;
        local_80 = 0;
        puVar8 = (undefined1 *)&local_80;
      }
      else {
        puVar10 = (ulonglong *)&local_68;
        local_70._4_4_ = 0;
        local_70._0_4_ = 0;
      }
      uVar12 = 0;
      uVar14 = 0;
      uVar11 = 0;
      goto LAB_00044e50;
    }
    uVar14 = 0;
    uVar12 = 0;
    puVar8 = __anon_1006639909;
  }
  else {
    puVar10 = &local_88;
    uVar18 = uVar18 | 0x8000;
    puVar8 = (undefined1 *)&local_90;
LAB_00044e50:
    *(uint *)puVar10 = uVar11;
    *(uint *)((int)puVar10 + 4) = uVar18;
  }
  local_78 = *(u64 *)((int)puVar8 + 8);
                    /* Unresolved local var: f64 a8@[???]
                       Unresolved local var: f64 a9@[???]
                       Unresolved local var: f64 a10@[???]
                       Unresolved local var: f64 a11@[???]
                       Unresolved local var: f128 r@[???]
                       Unresolved local var: f128 rr@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 a10_11@[???]
                       Unresolved local var: f64 a8_9@[???]
                       Unresolved local var: f64 ss@[???]
                       Unresolved local var: f64 a8_11@[???]
                       Unresolved local var: f128 a2_11@[???] */
  local_80 = CONCAT44(uVar12,uVar14);
  add_f128(x,(f128)in_q1);
  uVar12 = local_64;
  uVar14 = local_70._4_4_;
  uVar7 = (uint)local_70;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
  uVar11 = local_64 & 0x7fffffff;
  if (uVar11 + 0xc3ff0000 < uVar11 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar15 = local_70._4_4_ >> 0x1c | local_68 << 4;
    uVar11 = local_70._4_4_ & 0xfffffff;
    uVar18 = local_64 << 4 | local_68 >> 0x1c;
    if (uVar11 < 0x8000000 || 0x8000000 - uVar11 < (uint)((uint)local_70 == 0)) {
      uVar18 = uVar18 + 0x40000000;
      if ((uint)local_70 == 0 && uVar11 == 0x8000000) {
        uVar9 = local_70._4_4_ >> 0x1c & 1;
        bVar19 = CARRY4(uVar15,uVar9);
        uVar15 = uVar15 + uVar9;
        uVar18 = uVar18 + bVar19;
      }
    }
    else {
      bVar19 = 0xfffffffe < uVar15;
      uVar15 = uVar15 + 1;
      uVar18 = uVar18 + 0x40000000 + (uint)bVar19;
    }
  }
  else if (uVar11 < 0x7fff0000 ||
           0x7fff0000 - uVar11 <
           (uint)(-local_68 < (uint)(-local_70._4_4_ < (uint)((uint)local_70 == 0)))) {
    if (uVar11 < 0x43ff0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar9 = 0x3c01 - (uVar11 >> 0x10);
      uVar15 = 0;
      uVar18 = 0;
      if (uVar9 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        local_178 = 0;
        local_17c = 0;
        local_180 = 0;
        uVar18 = (uVar11 >> 0x10) - 1;
        local_174 = 0;
        auStack_170[0] = (uint)local_70;
        auStack_170[1] = local_70._4_4_;
        auStack_170[2] = local_68;
        auStack_170[3] = local_64 & 0xffff | 0x10000;
        iVar13 = -(uVar18 >> 3 & 0xc);
        local_1b0[4] = (uint)local_70;
        uVar15 = *(uint *)((int)local_1b0 + iVar13 + 0x44);
        local_184 = 0;
        local_188 = 0;
        local_18c = 0;
        local_190 = 0;
        uVar11 = *(uint *)((int)local_1b0 + iVar13 + 0x48) |
                 *(uint *)((int)local_1b0 + iVar13 + 0x40);
        local_19c = local_70._4_4_;
        local_194 = auStack_170[3];
        local_198 = local_68;
        uVar17 = (uVar9 & 0x7f) >> 5;
        uVar18 = uVar18 & 0x1f;
        bVar19 = (uVar11 | uVar15 | *(uint *)((int)local_1b0 + iVar13 + 0x4c)) << uVar18 != 0;
        bVar6 = ((uVar15 | uVar11) >> 1) >> (uVar18 ^ 0x1f) != 0;
        uVar9 = uVar9 & 0x1f;
        uVar11 = uVar9 ^ 0x1f;
        iVar13 = (local_1b0[uVar17 + 5] << 1) << uVar11;
        uVar18 = local_1b0[uVar17 + 6] >> uVar9 | (local_1b0[uVar17 + 7] << 1) << uVar11;
        uVar11 = local_1b0[uVar17 + 5] >> uVar9 | (local_1b0[uVar17 + 6] << 1) << uVar11;
        uVar1 = uVar11 >> 0x1c;
        uVar15 = uVar1 | uVar18 << 4;
        uVar18 = (local_1b0[uVar17 + 7] >> uVar9) << 4 | uVar18 >> 0x1c;
        uVar11 = uVar11 & 0xfffffff;
        if (uVar11 < 0x8000001 &&
            (uint)((local_1b0[uVar17 + 4] >> uVar9 != 0 || iVar13 != 0) || (bVar19 || bVar6)) <=
            uVar11 + 0xf8000000) {
          if (((local_1b0[uVar17 + 4] >> uVar9 != 0 || iVar13 != 0) || (bVar19 || bVar6)) ||
              uVar11 != 0x8000000) goto LAB_000450e8;
          uVar1 = uVar1 & 1;
          bVar19 = CARRY4(uVar1,uVar15);
          uVar15 = uVar1 + uVar15;
        }
        else {
          bVar19 = 0xfffffffe < uVar15;
          uVar15 = uVar15 + 1;
        }
        uVar18 = uVar18 + bVar19;
      }
    }
    else {
      uVar15 = 0;
      uVar18 = 0x7ff00000;
    }
  }
  else {
    uVar15 = local_70._4_4_ >> 0x1c | local_68 << 4;
    uVar18 = (local_64 & 0x7fff) << 4 | local_68 >> 0x1c | 0x7ff80000;
  }
LAB_000450e8:
  a_01.lo._0_4_ = &local_110;
  b_01.lo._4_4_ = local_64;
  b_01.lo._0_4_ = local_68;
  b_01.hi._0_4_ = (uint)local_70;
  b_01.hi._4_4_ = local_70._4_4_;
  a_01.lo._4_4_ = uVar11;
  a_01.hi._4_4_ = local_70._4_4_;
  a_01.hi._0_4_ = (uint)local_70;
  __multf3(a_01,b_01);
  b_02.lo._4_4_ = uVar12;
  b_02.lo._0_4_ = local_68;
  b_02.hi._0_4_ = 0xd369c582;
  b_02.hi._4_4_ = 0x686ccf95;
  a_02.lo._4_4_ = 0xfc588b0c;
  a_02.lo._0_4_ = &local_100;
  a_02.hi._4_4_ = uVar14;
  a_02.hi._0_4_ = uVar7;
  __multf3(a_02,b_02);
  local_80 = local_100;
  local_78 = uStack_f8;
  local_90 = 0x76f5c0688f025e23;
  local_88 = 0x3ff2430912f86c78;
  add_f128(x,(f128)in_q1);
  uVar3 = CONCAT44(local_70._4_4_,(uint)local_70);
  b_03.lo._4_4_ = uVar12;
  b_03.lo._0_4_ = local_68;
  b_03.hi._0_4_ = 0x96ac539b;
  b_03.hi._4_4_ = 0x110717f6;
  a_03.lo._4_4_ = 0xfe78a673;
  a_03.lo._0_4_ = &local_f0;
  a_03.hi._4_4_ = uVar14;
  a_03.hi._0_4_ = uVar7;
  __multf3(a_03,b_03);
  local_80 = local_f0;
  local_78 = uStack_e8;
  local_90 = 0x729ccbbe084b8110;
  local_88 = 0x3ff83b2ab6fba4e7;
  add_f128(x,(f128)in_q1);
  uVar4 = CONCAT44(local_70._4_4_,(uint)local_70);
  b_04.lo._4_4_ = uVar12;
  b_04.lo._0_4_ = local_68;
  b_04.hi._0_4_ = 0x2bb32bde;
  b_04.hi._4_4_ = 0xf8b33a76;
  a_04.lo._4_4_ = 0x8d704a0b;
  a_04.lo._0_4_ = &local_e0;
  a_04.hi._4_4_ = uVar14;
  a_04.hi._0_4_ = uVar7;
  __multf3(a_04,b_04);
  local_80 = local_e0;
  local_78 = uStack_d8;
  local_90 = 0xea86f16b06ec9740;
  local_88 = 0x3ffcebfbdff82c58;
  add_f128(x,(f128)in_q1);
  dVar20 = (double)CONCAT44(uVar18 | uVar12 & 0x80000000,uVar15);
  uVar5 = CONCAT44(local_70._4_4_,(uint)local_70);
  dVar20 = dVar20 * 1.017808600923766e-07 + 1.321548679014168e-06 +
           dVar20 * dVar20 * (dVar20 * 4.445540987582123e-10 + 7.0549159308426e-09);
  uVar18 = SUB84(dVar20,0);
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  uVar11 = (uint)((ulonglong)dVar20 >> 0x20) & 0x7fffffff;
  if ((uVar11 - 0x100000 < 0x7fe00000) || (0x7fefffff < uVar11)) {
    uVar2 = (longlong)dVar20 << 0x1c;
    iVar13 = 0;
  }
  else if (uVar18 == 0 && ((ulonglong)dVar20 & 0x7fffffff00000000) == 0) {
    iVar13 = 0;
    uVar2 = 0;
  }
  else {
                    /* Unresolved local var: u32 resultExponent@[???] */
    local_1b0[0] = uVar18;
    local_1b0[1] = uVar11;
    local_1b0[2] = 0;
    iVar13 = LZCOUNT(uVar18) + 0x20;
    local_1b0[3] = 0;
    if (((ulonglong)dVar20 & 0x7fffffff00000000) != 0) {
      iVar13 = LZCOUNT(uVar11);
    }
    uVar11 = iVar13 + 0x31U & 0x1f;
    iVar13 = -(iVar13 + 0x31U >> 3 & 0xc);
    uVar18 = *(uint *)((int)local_1b0 + iVar13);
    uVar2 = (ulonglong)
            (*(int *)((int)local_1b0 + iVar13 + 4) << uVar11 | (uVar18 >> 1) >> (uVar11 ^ 0x1f));
    iVar13 = uVar18 << uVar11;
  }
  a_05.lo._4_4_ = (undefined4)uVar2;
  b_05.lo._4_4_ = local_104;
  b_05.lo._0_4_ = local_108;
  b_05.hi._0_4_ = iVar13;
  b_05.hi._4_4_ = a_05.lo._4_4_;
  a_05.lo._0_4_ = local_d0;
  a_05.hi._4_4_ = local_10c;
  a_05.hi._0_4_ = local_110;
  __multf3(a_05,b_05);
  local_90 = uVar3;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_06.lo._4_4_ = local_104;
  b_06.lo._0_4_ = local_108;
  b_06.hi._0_4_ = (uint)local_70;
  b_06.hi._4_4_ = local_70._4_4_;
  a_06.lo._4_4_ = local_70._4_4_;
  a_06.lo._0_4_ = local_c0;
  a_06.hi._4_4_ = local_10c;
  a_06.hi._0_4_ = local_110;
  __multf3(a_06,b_06);
  local_90 = uVar4;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_07.lo._4_4_ = local_104;
  b_07.lo._0_4_ = local_108;
  b_07.hi._0_4_ = (uint)local_70;
  b_07.hi._4_4_ = local_70._4_4_;
  a_07.lo._4_4_ = local_70._4_4_;
  a_07.lo._0_4_ = local_b0;
  a_07.hi._4_4_ = local_10c;
  a_07.hi._0_4_ = local_110;
  __multf3(a_07,b_07);
  local_90 = uVar5;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_08.lo._4_4_ = uVar12;
  b_08.lo._0_4_ = local_68;
  b_08.hi._0_4_ = (uint)local_70;
  b_08.hi._4_4_ = local_70._4_4_;
  a_08.lo._4_4_ = local_70._4_4_;
  a_08.lo._0_4_ = &local_a0;
  a_08.hi._4_4_ = uVar14;
  a_08.hi._0_4_ = uVar7;
  __multf3(a_08,b_08);
  local_80 = local_a0;
  local_78 = uStack_98;
  local_90 = 0xf35793c7673007e6;
  local_88 = 0x3ffe62e42fefa39e;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_09.lo._0_4_ = (uint *)&local_70;
  b_09.lo._4_4_ = uVar12;
  b_09.lo._0_4_ = local_68;
  b_09.hi._0_4_ = (uint)local_70;
  b_09.hi._4_4_ = local_70._4_4_;
  a_09.lo._4_4_ = local_70._4_4_;
  a_09.hi._4_4_ = uVar14;
  a_09.hi._0_4_ = uVar7;
  __multf3(a_09,b_09);
  expFinalize((usize)(local_1b0 + 0x1c),local_64);
  *in_r0 = local_140;
  in_r0[1] = uStack_13c;
  in_r0[2] = uStack_138;
  in_r0[3] = uStack_134;
  return;
}

