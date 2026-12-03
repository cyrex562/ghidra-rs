
void __multf3(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  longlong lVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  undefined8 *puVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint *puVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint *puVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  bool bVar37;
  bool bVar38;
  bool bVar39;
  bool bVar40;
  bool bVar41;
  bool bVar42;
  byte in_Q;
  undefined8 uVar43;
  uint in_stack_00000010;
  uint in_stack_00000014;
  int local_198;
  uint local_18c;
  uint local_188;
  uint local_184;
  uint local_180;
  uint local_17c;
  uint local_168 [7];
  uint local_14c;
  undefined4 local_148;
  undefined4 local_144;
  undefined4 local_140;
  undefined4 local_13c;
  uint local_138;
  uint local_134;
  uint local_130;
  uint local_12c;
  undefined4 local_128;
  undefined4 local_124;
  undefined4 local_120;
  undefined4 local_11c;
  undefined4 local_118;
  undefined4 local_114;
  undefined4 local_110;
  undefined4 local_10c;
  uint local_108 [24];
  uint local_a8;
  uint local_a4;
  uint auStack_a0 [2];
  uint local_98 [4];
  uint local_88 [4];
  uint local_78 [4];
  uint local_68 [4];
  uint local_58 [4];
  uint local_48 [4];
  uint local_38;
  uint local_34;
  uint auStack_30 [3];
  
  local_108[0x15] = a.hi._4_4_;
  local_180 = (uint)a.hi;
  puVar7 = (undefined8 *)a.lo;
                    /* Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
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
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u128 productHi@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u128 productLo@[???]
                       Unresolved local var: u128 result@[???] */
  uVar10 = 0x7fff;
  uVar15 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  uVar22 = (in_stack_00000014 ^ b.lo._4_4_) & 0x80000000;
  uVar8 = (b.lo._4_4_ & 0x7fffffff) >> 0x10;
  local_108[0xb] = in_stack_00000014 & 0xffff;
  bVar37 = 0xffff8001 < uVar8 - 0x7fff;
  if (bVar37) {
    uVar10 = uVar15 - 0x7fff;
  }
  local_18c = b.hi._4_4_;
  local_108[0x13] = b.lo._4_4_ & 0xffff;
  local_184 = (uint)b.hi;
  local_17c = (uint)b.lo;
  if (bVar37 && 0xffff8001 < uVar10) {
    local_198 = 0;
  }
  else {
    uVar10 = b.lo._4_4_ & 0x7fffffff;
    if (0x7ffeffff < uVar10 &&
        (uint)(-(uint)b.lo < (uint)(-local_108[0x15] < (uint)(local_180 == 0))) <=
        0x7fff0000 - uVar10) {
      puVar27 = local_168 + 0x2c;
      puVar14 = local_168 + 0x2e;
      local_108[0x14] = local_180;
      uVar22 = b.lo._4_4_ | 0x8000;
      goto LAB_0004ebfc;
    }
    uVar9 = in_stack_00000014 & 0x7fffffff;
    if (0x7ffeffff < uVar9 &&
        (uint)(-in_stack_00000010 < (uint)(-b.hi._4_4_ < (uint)((uint)b.hi == 0))) <=
        0x7fff0000 - uVar9) {
      puVar27 = &local_a8;
      puVar14 = auStack_a0;
      local_a8 = (uint)b.hi;
      local_a4 = b.hi._4_4_;
      uVar22 = in_stack_00000014 | 0x8000;
      local_17c = in_stack_00000010;
      goto LAB_0004ebfc;
    }
    if ((local_180 == 0 && (uint)b.lo == 0) && (local_108[0x15] == 0 && uVar10 == 0x7fff0000)) {
      if (((uint)b.hi == 0 && in_stack_00000010 == 0) && (b.hi._4_4_ == 0 && uVar9 == 0)) {
        uVar43 = *(undefined8 *)(DAT_0004ec90 + 0x4ec28);
        *puVar7 = *(undefined8 *)(DAT_0004ec90 + 0x4ec20);
        puVar7[1] = uVar43;
        return;
      }
      puVar27 = local_98;
      puVar14 = local_98 + 2;
      local_98[1] = 0;
      uVar22 = uVar22 | 0x7fff0000;
      local_17c = 0;
      local_98[0] = 0;
      goto LAB_0004ebfc;
    }
    if (((uint)b.hi == 0 && in_stack_00000010 == 0) && (b.hi._4_4_ == 0 && uVar9 == 0x7fff0000)) {
      if ((local_180 == 0 && (uint)b.lo == 0) && (local_108[0x15] == 0 && uVar10 == 0)) {
        uVar43 = *(undefined8 *)(DAT_0004ec94 + 0x4ec40);
        *puVar7 = *(undefined8 *)(DAT_0004ec94 + 0x4ec38);
        puVar7[1] = uVar43;
        return;
      }
      puVar27 = local_88;
      puVar14 = local_88 + 2;
      local_88[1] = 0;
      uVar22 = uVar22 | 0x7fff0000;
      local_17c = 0;
      local_88[0] = 0;
      goto LAB_0004ebfc;
    }
    if ((local_180 == 0 && (uint)b.lo == 0) && (local_108[0x15] == 0 && uVar10 == 0)) {
      puVar27 = local_78;
      puVar14 = local_78 + 2;
      local_78[1] = 0;
      local_17c = 0;
      local_78[0] = 0;
      goto LAB_0004ebfc;
    }
    if (((uint)b.hi == 0 && in_stack_00000010 == 0) && (b.hi._4_4_ == 0 && uVar9 == 0)) {
      puVar27 = local_68;
      puVar14 = local_68 + 2;
      local_68[1] = 0;
      local_17c = 0;
      local_68[0] = 0;
      goto LAB_0004ebfc;
    }
    local_198 = 0;
    if (uVar10 < 0x10000) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
      local_108[0xe] = 0;
      local_108[0xf] = 0;
      local_108[0x10] = local_180;
      local_108[0x11] = local_108[0x15];
      iVar17 = LZCOUNT(local_180) + 0x20;
      local_108[0xd] = 0;
      local_108[0xc] = 0;
      iVar13 = LZCOUNT((uint)b.lo) + 0x20;
      local_108[0x12] = (uint)b.lo;
      if (local_108[0x13] != 0) {
        iVar13 = LZCOUNT(local_108[0x13]);
      }
      if (local_108[0x15] != 0) {
        iVar17 = LZCOUNT(local_108[0x15]);
      }
      if ((uint)b.lo == 0 && local_108[0x13] == 0) {
        iVar13 = iVar17 + 0x40;
      }
      uVar10 = iVar13 - 0xf;
      iVar13 = -(uVar10 >> 3 & 0xc);
      local_180 = *(uint *)((int)local_168 + iVar13 + 0xa0);
      uVar21 = *(uint *)((int)local_168 + iVar13 + 0xa4);
      uVar25 = *(uint *)((int)local_168 + iVar13 + 0xa8);
      uVar19 = uVar10 & 0x1f;
      uVar31 = uVar19 ^ 0x1f;
      local_108[0x15] = uVar21 << uVar19 | (local_180 >> 1) >> uVar31;
      local_17c = uVar25 << uVar19 | (uVar21 >> 1) >> uVar31;
      local_180 = local_180 << uVar19;
      local_198 = 1 - (uVar10 & 0xff);
      local_108[0x13] = *(int *)((int)local_168 + iVar13 + 0xac) << uVar19 | (uVar25 >> 1) >> uVar31
      ;
    }
    if (uVar9 < 0x10000) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
      local_108[8] = (uint)b.hi;
      iVar17 = LZCOUNT((uint)b.hi) + 0x20;
      local_108[7] = 0;
      local_108[6] = 0;
      local_108[5] = 0;
      local_108[4] = 0;
      local_108[9] = b.hi._4_4_;
      iVar13 = LZCOUNT(in_stack_00000010) + 0x20;
      if (local_108[0xb] != 0) {
        iVar13 = LZCOUNT(local_108[0xb]);
      }
      if (b.hi._4_4_ != 0) {
        iVar17 = LZCOUNT(b.hi._4_4_);
      }
      if (in_stack_00000010 == 0 && local_108[0xb] == 0) {
        iVar13 = iVar17 + 0x40;
      }
      uVar10 = iVar13 - 0xf;
      uVar21 = uVar10 & 0x1f;
      uVar31 = uVar21 ^ 0x1f;
      iVar13 = -(uVar10 >> 3 & 0xc);
      uVar9 = *(uint *)((int)local_168 + iVar13 + 0x80);
      uVar19 = *(uint *)((int)local_168 + iVar13 + 0x84);
      uVar25 = *(uint *)((int)local_168 + iVar13 + 0x88);
      local_184 = uVar9 << uVar21;
      local_18c = uVar19 << uVar21 | (uVar9 >> 1) >> uVar31;
      local_108[0xb] = *(int *)((int)local_168 + iVar13 + 0x8c) << uVar21 | (uVar25 >> 1) >> uVar31;
      local_198 = (local_198 - (uVar10 & 0xff)) + 1;
      in_stack_00000010 = uVar25 << uVar21 | (uVar19 >> 1) >> uVar31;
    }
  }
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product44@[???] */
  local_108[0x13] = local_108[0x13] | 0x10000;
  uVar20 = local_108[0xb] << 0xf | in_stack_00000010 >> 0x11 | 0x80000000;
  uVar21 = local_18c << 0xf | local_184 >> 0x11;
  uVar9 = (uint)((ulonglong)local_108[0x15] * (ulonglong)uVar20 >> 0x20);
  uVar23 = local_18c >> 0x11 | in_stack_00000010 << 0xf;
  uVar2 = (ulonglong)uVar21 * (ulonglong)local_108[0x13];
  uVar10 = (uint)(uVar2 >> 0x20);
  lVar1 = (ulonglong)local_108[0x15] * (ulonglong)uVar20 +
          ((ulonglong)uVar10 << 0x20 | uVar2 & 0xffffffff);
  uVar25 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar3 = (ulonglong)local_17c * (ulonglong)uVar23;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar10 = (uint)(CARRY4(uVar9,uVar10) ||
                 CARRY4(uVar9 + uVar10,
                        (uint)CARRY4((uint)((ulonglong)local_108[0x15] * (ulonglong)uVar20),
                                     (uint)uVar2)));
  uVar11 = (uint)(lVar1 + lVar3);
  bVar38 = CARRY4(uVar25,uVar19) || CARRY4(uVar25 + uVar19,(uint)CARRY4((uint)lVar1,(uint)lVar3));
  uVar28 = (uint)((ulonglong)(lVar1 + lVar3) >> 0x20);
  bVar37 = (((byte)(bVar38 << 2 | in_Q) & 0x1f) >> 2 & 1) != 0;
  uVar24 = (uint)((ulonglong)local_108[0x13] * (ulonglong)uVar20);
  uVar32 = uVar24 + uVar10 + (uint)bVar37;
  uVar16 = (uint)((ulonglong)local_108[0x13] * (ulonglong)uVar23 >> 0x20);
  uVar4 = (ulonglong)local_17c * (ulonglong)uVar20;
  uVar12 = (uint)(uVar4 >> 0x20);
  lVar1 = (ulonglong)local_108[0x13] * (ulonglong)uVar23 +
          ((ulonglong)uVar12 << 0x20 | uVar4 & 0xffffffff);
  uVar18 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar3 = lVar1 + CONCAT44(uVar32,uVar28);
  uVar25 = (uint)lVar3;
  uVar31 = (uint)((ulonglong)lVar3 >> 0x20);
  local_184 = local_184 << 0xf;
  uVar29 = (uint)((ulonglong)local_184 * (ulonglong)local_17c >> 0x20);
  uVar2 = (ulonglong)local_108[0x15] * (ulonglong)uVar21;
  uVar9 = (uint)(uVar2 >> 0x20);
  lVar3 = (ulonglong)local_184 * (ulonglong)local_17c +
          ((ulonglong)uVar9 << 0x20 | uVar2 & 0xffffffff);
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar9 = (uint)(CARRY4(uVar29,uVar9) ||
                CARRY4(uVar29 + uVar9,
                       (uint)CARRY4((uint)((ulonglong)local_184 * (ulonglong)local_17c),(uint)uVar2)
                      ));
  lVar5 = (ulonglong)local_180 * (ulonglong)uVar23;
  uVar29 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar6 = lVar3 + lVar5;
  bVar39 = CARRY4(uVar19,uVar29) || CARRY4(uVar19 + uVar29,(uint)CARRY4((uint)lVar3,(uint)lVar5));
  uVar29 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar19 = (uint)CARRY4(uVar9,(uint)bVar39);
  bVar40 = CARRY4(uVar11,uVar9) || CARRY4(uVar11 + uVar9,(uint)bVar39);
  uVar11 = uVar11 + uVar9 + (uint)bVar39;
  lVar5 = (ulonglong)local_180 * (ulonglong)uVar20;
  uVar30 = (uint)((ulonglong)lVar5 >> 0x20);
  bVar39 = CARRY4(uVar25,uVar19) || CARRY4(uVar25 + uVar19,(uint)bVar40);
  uVar19 = uVar25 + uVar19 + (uint)bVar40;
  uVar2 = (ulonglong)uVar21 * (ulonglong)local_17c;
  uVar9 = (uint)(uVar2 >> 0x20);
  uVar33 = uVar31 + bVar39;
  lVar3 = (ulonglong)local_184 * (ulonglong)local_108[0x13] +
          ((ulonglong)uVar9 << 0x20 | uVar2 & 0xffffffff);
  uVar25 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar34 = (uint)((ulonglong)local_184 * (ulonglong)local_108[0x13] >> 0x20);
  uVar9 = (uint)(CARRY4(uVar34,uVar9) ||
                CARRY4(uVar34 + uVar9,
                       (uint)CARRY4((uint)((ulonglong)local_184 * (ulonglong)local_108[0x13]),
                                    (uint)uVar2)));
  bVar40 = CARRY4(uVar25,uVar30) || CARRY4(uVar25 + uVar30,(uint)CARRY4((uint)lVar3,(uint)lVar5));
  uVar25 = (uint)((ulonglong)(lVar3 + lVar5) >> 0x20);
  uVar34 = uVar9 + bVar40;
  uVar30 = (uint)((ulonglong)local_108[0x15] * (ulonglong)uVar23 >> 0x20);
  bVar41 = CARRY4(uVar25,uVar30) ||
           CARRY4(uVar25 + uVar30,
                  (uint)CARRY4((uint)(lVar3 + lVar5),
                               (uint)((ulonglong)local_108[0x15] * (ulonglong)uVar23)));
  lVar3 = (ulonglong)local_108[0x15] * (ulonglong)uVar23 + lVar5 + lVar3;
  uVar26 = (uint)lVar3;
  uVar25 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar35 = uVar34 + bVar41;
  uVar34 = (uint)CARRY4(uVar9,(uint)bVar40) + (uint)CARRY4(uVar34,(uint)bVar41);
  uVar30 = uVar11 + uVar25;
  bVar40 = CARRY4(uVar19,uVar35) || CARRY4(uVar19 + uVar35,(uint)CARRY4(uVar11,uVar25));
  uVar36 = uVar19 + uVar35 + (uint)CARRY4(uVar11,uVar25);
  uVar35 = uVar33 + uVar34 + (uint)bVar40;
  uVar25 = (uint)((ulonglong)local_108[0x15] * (ulonglong)local_184 >> 0x20);
  uVar2 = (ulonglong)local_180 * (ulonglong)uVar21;
  uVar9 = (uint)(uVar2 >> 0x20);
  lVar3 = (ulonglong)local_108[0x15] * (ulonglong)local_184 +
          ((ulonglong)uVar9 << 0x20 | uVar2 & 0xffffffff);
  uVar21 = (uint)lVar3;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar41 = CARRY4(uVar25,uVar9) ||
           CARRY4(uVar25 + uVar9,
                  (uint)CARRY4((uint)((ulonglong)local_108[0x15] * (ulonglong)local_184),(uint)uVar2
                              ));
  uVar9 = (uint)bVar41;
  lVar3 = lVar6 + (ulonglong)CONCAT14(bVar41,uVar19);
  uVar11 = (uint)lVar3;
  uVar25 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar9 = (uint)(CARRY4(uVar29,uVar9) || CARRY4(uVar29 + uVar9,(uint)CARRY4((uint)lVar6,uVar19)));
  uVar19 = (uint)CARRY4(uVar9,(uint)CARRY4(uVar25,uVar26));
  bVar41 = CARRY4(uVar30,uVar9) || CARRY4(uVar30 + uVar9,(uint)CARRY4(uVar25,uVar26));
  local_17c = uVar30 + uVar9 + (uint)CARRY4(uVar25,uVar26);
  bVar42 = CARRY4(uVar36,uVar19) || CARRY4(uVar36 + uVar19,(uint)bVar41);
  local_108[1] = uVar36 + uVar19 + (uint)bVar41;
  local_108[2] = uVar35 + bVar42;
  uVar2 = (ulonglong)local_180;
  local_180 = (uint)(uVar2 * local_184);
  uVar9 = (uint)(uVar2 * local_184 >> 0x20);
  local_108[3] = (uint)CARRY4(uVar10,(uint)bVar38) +
                 (int)((ulonglong)local_108[0x13] * (ulonglong)uVar20 >> 0x20) +
                 (uint)(CARRY4(uVar24,uVar10) || CARRY4(uVar24 + uVar10,(uint)bVar37)) +
                 (uint)(CARRY4(uVar16,uVar12) ||
                       CARRY4(uVar16 + uVar12,
                              (uint)CARRY4((uint)((ulonglong)local_108[0x13] * (ulonglong)uVar23),
                                           (uint)uVar4))) +
                 (uint)(CARRY4(uVar32,uVar18) ||
                       CARRY4(uVar32 + uVar18,(uint)CARRY4(uVar28,(uint)lVar1))) +
                 (uint)CARRY4(uVar31,(uint)bVar39) +
                 (uint)(CARRY4(uVar33,uVar34) || CARRY4(uVar33 + uVar34,(uint)bVar40)) +
                 (uint)CARRY4(uVar35,(uint)bVar42);
  local_168[1] = uVar21 + uVar9;
  local_184 = uVar11 + CARRY4(uVar21,uVar9);
  local_188 = uVar25 + uVar26 + (uint)CARRY4(uVar11,(uint)CARRY4(uVar21,uVar9));
  local_198 = uVar8 + uVar15 + local_198;
  iVar13 = local_198 + -0x3fff;
  if ((local_108[3] & 0x10000) == 0) {
    uVar8 = local_180 >> 0x1f;
    uVar10 = local_108[1] >> 0x1f;
    uVar15 = local_184 >> 0x1f;
    local_108[1] = local_108[1] * 2 | local_17c >> 0x1f;
    local_17c = local_17c * 2 | local_188 >> 0x1f;
    local_108[3] = local_108[3] * 2 | local_108[2] >> 0x1f;
    local_180 = local_180 << 1;
    local_108[2] = local_108[2] * 2 | uVar10;
    local_184 = local_184 * 2 | local_168[1] >> 0x1f;
    local_188 = local_188 * 2 | uVar15;
    local_168[1] = local_168[1] * 2 | uVar8;
    if (0x7ffe < iVar13) goto LAB_0004e69c;
  }
  else {
    iVar13 = local_198 + -0x3ffe;
    if (0x7ffe < iVar13) {
LAB_0004e69c:
      local_17c = 0;
      puVar27 = local_58;
      puVar14 = local_58 + 2;
      local_58[1] = 0;
      local_58[0] = 0;
      uVar22 = uVar22 | 0x7fff0000;
      goto LAB_0004ebfc;
    }
  }
  if (iVar13 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
    uVar8 = 1 - iVar13;
    if (0x7f < uVar8) {
      puVar27 = local_48;
      puVar14 = local_48 + 2;
      local_48[1] = 0;
      local_17c = 0;
      local_48[0] = 0;
      goto LAB_0004ebfc;
    }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
    local_168[0] = local_180;
    local_13c = 0;
    local_140 = 0;
    local_144 = 0;
    local_148 = 0;
    local_168[4] = local_180;
    local_168[5] = local_168[1];
    local_168[2] = local_184;
    local_108[0] = local_17c;
    local_10c = 0;
    local_110 = 0;
    local_114 = 0;
    local_118 = 0;
    local_168[6] = local_184;
    uVar19 = iVar13 - 1U >> 3 & 0xc;
    local_168[3] = local_188;
    uVar15 = iVar13 - 1U & 0x1f;
    local_14c = local_188;
    uVar31 = uVar15 ^ 0x1f;
    iVar13 = -uVar19;
    local_11c = 0;
    local_120 = 0;
    local_124 = 0;
    local_128 = 0;
    local_138 = local_17c;
    local_134 = local_108[1];
    local_130 = local_108[2];
    uVar9 = *(uint *)((int)local_168 + iVar13 + 4);
    local_12c = local_108[3];
    uVar10 = *(uint *)((int)local_168 + iVar13 + 8) | *(uint *)((int)local_168 + iVar13);
    uVar25 = (uVar8 & 0x7f) >> 5;
    uVar8 = uVar8 & 0x1f;
    iVar17 = -uVar19;
    uVar21 = *(uint *)((int)local_168 + iVar17 + 0x60);
    local_180 = local_168[uVar25 + 4] >> uVar8 | (local_168[uVar25 + 5] << 1) << (uVar8 ^ 0x1f) |
                uVar21 << uVar15 |
                (uint)((uVar10 | uVar9 | *(uint *)((int)local_168 + iVar13 + 0xc)) << uVar15 != 0 ||
                      ((uVar9 | uVar10) >> 1) >> uVar31 != 0);
    uVar9 = uVar8 ^ 0x1f;
    uVar10 = *(uint *)((int)local_168 + iVar17 + 100);
    uVar19 = *(uint *)((int)local_168 + iVar17 + 0x68);
    local_168[1] = uVar10 << uVar15 | (uVar21 >> 1) >> uVar31 |
                   local_168[uVar25 + 5] >> uVar8 | (local_168[uVar25 + 6] << 1) << uVar9;
    local_184 = uVar19 << uVar15 | (uVar10 >> 1) >> uVar31 |
                local_168[uVar25 + 6] >> uVar8 | (local_168[uVar25 + 7] << 1) << uVar9;
    local_108[2] = local_168[uVar25 + 0xe] >> uVar8 | (local_168[uVar25 + 0xf] << 1) << uVar9;
    local_108[1] = local_168[uVar25 + 0xd] >> uVar8 | (local_168[uVar25 + 0xe] << 1) << uVar9;
    uVar10 = local_168[uVar25 + 0xf] >> uVar8;
    local_17c = local_168[uVar25 + 0xc] >> uVar8 | (local_168[uVar25 + 0xd] << 1) << uVar9;
    local_188 = *(int *)((int)local_168 + iVar17 + 0x6c) << uVar15 | (uVar19 >> 1) >> uVar31 |
                local_168[uVar25 + 7] >> uVar8;
  }
  else {
    uVar10 = (local_108[3] & 0xffff) + iVar13 * 0x10000;
  }
  puVar27 = &local_38;
  bVar37 = CARRY4(local_108[1],(uint)(0xfffffffe < local_17c));
  bVar38 = 0x80000000 - local_188 <
           (uint)(-local_184 < (uint)(-local_168[1] < (uint)(local_180 == 0)));
  uVar15 = uVar10 + CARRY4(local_108[2],(uint)bVar37);
  uVar8 = local_17c + 1;
  if (local_188 < 0x80000000 || bVar38) {
    uVar15 = uVar10;
    uVar8 = local_17c;
  }
  uVar19 = uVar8 & 1;
  uVar9 = local_108[1] + (0xfffffffe < local_17c);
  uVar10 = local_108[2] + bVar37;
  if (local_188 < 0x80000000 || bVar38) {
    uVar9 = local_108[1];
    uVar10 = local_108[2];
  }
  puVar14 = auStack_30;
  bVar37 = CARRY4(uVar9,(uint)CARRY4(uVar8,uVar19));
  local_38 = uVar8 + uVar19;
  uVar21 = uVar15 + CARRY4(uVar10,(uint)bVar37);
  local_34 = uVar9 + CARRY4(uVar8,uVar19);
  if ((local_180 != 0 || local_184 != 0) || (local_168[1] != 0 || local_188 != 0x80000000)) {
    local_38 = uVar8;
    uVar21 = uVar15;
    local_34 = uVar9;
  }
  uVar22 = uVar21 | uVar22;
  local_17c = uVar10 + bVar37;
  if ((local_180 != 0 || local_184 != 0) || (local_168[1] != 0 || local_188 != 0x80000000)) {
    local_17c = uVar10;
  }
LAB_0004ebfc:
  *puVar14 = local_17c;
  puVar14[1] = uVar22;
  uVar43 = *(undefined8 *)(puVar27 + 2);
  *puVar7 = *(undefined8 *)puVar27;
  puVar7[1] = uVar43;
  return;
}

