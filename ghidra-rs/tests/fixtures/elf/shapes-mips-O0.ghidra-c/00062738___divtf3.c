
void __divtf3(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  bool bVar1;
  bool bVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  bool bVar7;
  longlong lVar8;
  longlong lVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint *puVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  int iVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  uint uVar38;
  uint in_stack_00000020;
  uint in_stack_00000024;
  uint local_c4;
  int local_bc;
  int local_a8;
  uint local_a4;
  uint local_88 [24];
  
  local_88[0x15] = a.hi._4_4_;
  local_88[0x14] = (uint)a.hi;
  puVar13 = (uint *)a.lo;
                    /* Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 implicitBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 exponentMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u64 q63b@[???]
                       Unresolved local var: u64 recip64@[???]
                       Unresolved local var: u64 correction64@[???]
                       Unresolved local var: u128 correction@[???]
                       Unresolved local var: u128 reciprocal@[???]
                       Unresolved local var: u64 q127blo@[???]
                       Unresolved local var: u64 cLo@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u128 quotient@[???]
                       Unresolved local var: u128 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar16 = (b.lo._4_4_ & 0x7fffffff) >> 0x10;
  uVar12 = (in_stack_00000024 & 0x7fffffff) >> 0x10;
  local_88[0xf] = in_stack_00000024 & 0xffff;
  uVar15 = (in_stack_00000024 ^ b.lo._4_4_) & 0x80000000;
  local_a4 = b.lo._4_4_ & 0xffff;
  if ((uVar16 - 0x7fff < 0xffff8002) || (uVar12 - 0x7fff < 0xffff8002)) {
    uVar37 = b.lo._4_4_ & 0x7fffffff;
    bVar7 = uVar37 >> 0x10 < 0x7fff;
    if ((uint)b.lo == 0 && uVar37 == 0x7fff0000) {
      bVar7 = local_88[0x15] == 0 && local_88[0x14] == 0;
    }
    if (!bVar7) {
      uVar15 = b.lo._4_4_ | 0x8000;
      b.hi._0_4_ = local_88[0x14];
      b.hi._4_4_ = local_88[0x15];
      goto LAB_00063bac;
    }
    uVar24 = in_stack_00000024 & 0x7fffffff;
    bVar7 = uVar24 >> 0x10 < 0x7fff;
    if (in_stack_00000020 == 0 && uVar24 == 0x7fff0000) {
      bVar7 = b.hi._4_4_ == 0 && (uint)b.hi == 0;
    }
    if (!bVar7) {
      uVar15 = in_stack_00000024 | 0x8000;
      b.lo._0_4_ = in_stack_00000020;
      goto LAB_00063bac;
    }
    if ((local_88[0x14] == 0 && (uint)b.lo == 0) && (local_88[0x15] == 0 && uVar37 == 0x7fff0000)) {
      if (((uint)b.hi == 0 && in_stack_00000020 == 0) && (b.hi._4_4_ == 0 && uVar24 == 0x7fff0000))
      {
        uVar15 = 0x7fff8000;
        b.hi._0_4_ = 0;
        b.hi._4_4_ = 0;
        b.lo._0_4_ = 0;
      }
      else {
        b.hi._0_4_ = 0;
        b.hi._4_4_ = 0;
        b.lo._0_4_ = 0;
        uVar15 = uVar15 | 0x7fff0000;
      }
      goto LAB_00063bac;
    }
    if (((uint)b.hi == 0 && in_stack_00000020 == 0) && (b.hi._4_4_ == 0 && uVar24 == 0x7fff0000)) {
      b.hi._0_4_ = 0;
      b.hi._4_4_ = 0;
      b.lo._0_4_ = 0;
      goto LAB_00063bac;
    }
    if ((local_88[0x14] == 0 && (uint)b.lo == 0) && (local_88[0x15] == 0 && uVar37 == 0)) {
      if (((uint)b.hi == 0 && in_stack_00000020 == 0) && (b.hi._4_4_ == 0 && uVar24 == 0)) {
        b.hi._0_4_ = 0;
        b.hi._4_4_ = 0;
        b.lo._0_4_ = 0;
        uVar15 = 0x7fff8000;
      }
      else {
        b.hi._0_4_ = 0;
        b.hi._4_4_ = 0;
        b.lo._0_4_ = 0;
      }
      goto LAB_00063bac;
    }
    if (((uint)b.hi == 0 && in_stack_00000020 == 0) && (b.hi._4_4_ == 0 && uVar24 == 0)) {
      b.hi._0_4_ = 0;
      b.hi._4_4_ = 0;
      b.lo._0_4_ = 0;
      uVar15 = uVar15 | 0x7fff0000;
      goto LAB_00063bac;
    }
    local_a8 = 0;
    if (((uint)b.lo != 0 || uVar37 != 0x10000) && uVar37 >> 0x10 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
      local_88[0x17] = local_a4;
      local_88[0x16] = (uint)b.lo;
      local_88[0x13] = 0;
      local_88[0x12] = 0;
      local_88[0x11] = 0;
      local_88[0x10] = 0;
      iVar11 = LZCOUNT((uint)b.lo) + 0x20;
      if (local_a4 != 0) {
        iVar11 = LZCOUNT(local_a4);
      }
      iVar23 = LZCOUNT(local_88[0x14]) + 0x20;
      if (local_88[0x15] != 0) {
        iVar23 = LZCOUNT(local_88[0x15]);
      }
      iVar23 = iVar23 + 0x40;
      if ((uint)b.lo != 0 || local_a4 != 0) {
        iVar23 = iVar11;
      }
      uVar37 = iVar23 - 0xf;
      iVar11 = -(uVar37 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_88 + iVar11 + 0x58);
      uVar22 = *(uint *)((int)local_88 + iVar11 + 0x54);
      local_88[0x14] = *(uint *)((int)local_88 + iVar11 + 0x50);
      uVar30 = uVar37 & 0x1f ^ 0x1f;
      local_a4 = *(int *)((int)local_88 + iVar11 + 0x5c) << (uVar37 & 0x1f) |
                 (uVar10 >> 1) >> uVar30;
      local_88[0x15] = uVar22 << (uVar37 & 0x1f) | (local_88[0x14] >> 1) >> uVar30;
      local_88[0x14] = local_88[0x14] << (uVar37 & 0x1f);
      b.lo._0_4_ = uVar10 << (uVar37 & 0x1f) | (uVar22 >> 1) >> uVar30;
      local_a8 = 1 - (uVar37 & 0xff);
    }
    if (!(in_stack_00000020 == 0 && uVar24 == 0x10000 || uVar24 >> 0x10 != 0)) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
      local_88[0xc] = (uint)b.hi;
      local_88[0xd] = b.hi._4_4_;
      local_88[0xb] = 0;
      local_88[10] = 0;
      local_88[9] = 0;
      local_88[8] = 0;
      iVar11 = LZCOUNT(in_stack_00000020) + 0x20;
      if (local_88[0xf] != 0) {
        iVar11 = LZCOUNT(local_88[0xf]);
      }
      iVar23 = LZCOUNT((uint)b.hi) + 0x20;
      if (b.hi._4_4_ != 0) {
        iVar23 = LZCOUNT(b.hi._4_4_);
      }
      iVar23 = iVar23 + 0x40;
      if (in_stack_00000020 != 0 || local_88[0xf] != 0) {
        iVar23 = iVar11;
      }
      uVar37 = iVar23 - 0xf;
      uVar30 = uVar37 & 0x1f ^ 0x1f;
      iVar11 = -(uVar37 >> 3 & 0xc);
      uVar24 = *(uint *)((int)local_88 + iVar11 + 0x38);
      uVar10 = *(uint *)((int)local_88 + iVar11 + 0x30);
      uVar22 = *(uint *)((int)local_88 + iVar11 + 0x34);
      b.hi._0_4_ = uVar10 << (uVar37 & 0x1f);
      local_88[0xf] =
           *(int *)((int)local_88 + iVar11 + 0x3c) << (uVar37 & 0x1f) | (uVar24 >> 1) >> uVar30;
      in_stack_00000020 = uVar24 << (uVar37 & 0x1f) | (uVar22 >> 1) >> uVar30;
      b.hi._4_4_ = uVar22 << (uVar37 & 0x1f) | (uVar10 >> 1) >> uVar30;
      local_a8 = (uVar37 & 0xff) + local_a8 + -1;
    }
  }
  else {
    local_a8 = 0;
  }
  uVar10 = b.hi._4_4_ >> 0x11 | in_stack_00000020 << 0xf;
  uVar30 = 0xf9de6484 - uVar10;
  local_88[0xf] = local_88[0xf] | 0x10000;
  uVar22 = local_88[0xf] << 0xf | in_stack_00000020 >> 0x11;
  uVar36 = 0x7504f333 - (uVar22 + (0xf9de6484 < uVar10));
  uVar37 = (uint)((ulonglong)uVar22 * (ulonglong)uVar36);
  lVar3 = (ulonglong)uVar22 * (ulonglong)uVar30 + ((ulonglong)uVar10 * (ulonglong)uVar30 >> 0x20);
  uVar33 = (uint)(lVar3 + (ulonglong)uVar10 * (ulonglong)uVar36 >> 0x20);
  uVar24 = uVar37 + uVar33;
  uVar37 = -((int)((ulonglong)uVar22 * (ulonglong)uVar36 >> 0x20) +
             (uint)(uVar33 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar24 < uVar37) +
            (uint)(uVar24 != 0));
  lVar3 = (ulonglong)uVar37 * (ulonglong)uVar30 + ((ulonglong)-uVar24 * (ulonglong)uVar30 >> 0x20);
  lVar4 = (ulonglong)-uVar24 * (ulonglong)uVar36 + lVar3;
  uVar24 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar37 * (ulonglong)uVar36 +
          (ulonglong)CONCAT14(uVar24 < (uint)((ulonglong)lVar3 >> 0x20),uVar24);
  uVar37 = (uint)lVar3;
  uVar33 = (uint)lVar4 >> 0x1f | uVar37 * 2;
  uVar36 = (int)((ulonglong)lVar3 >> 0x20) * 2 | uVar37 >> 0x1f;
  uVar37 = (uint)((ulonglong)uVar36 * (ulonglong)uVar22);
  lVar3 = (ulonglong)uVar36 * (ulonglong)uVar10 + ((ulonglong)uVar33 * (ulonglong)uVar10 >> 0x20);
  uVar24 = (uint)((ulonglong)uVar33 * (ulonglong)uVar22 + lVar3 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar24 = -((int)((ulonglong)uVar36 * (ulonglong)uVar22 >> 0x20) +
             (uint)(uVar24 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar30 < uVar37) +
            (uint)(uVar30 != 0));
  lVar3 = (ulonglong)uVar36 * (ulonglong)uVar24;
  uVar37 = (uint)lVar3;
  lVar4 = (ulonglong)uVar36 * (ulonglong)-uVar30 + ((ulonglong)uVar33 * (ulonglong)-uVar30 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar33 * (ulonglong)uVar24;
  uVar24 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar36 = (uint)lVar5 >> 0x1f | uVar30 * 2;
  uVar33 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar24 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar30 < uVar37)) * 2 | uVar30 >> 0x1f;
  uVar37 = (uint)((ulonglong)uVar33 * (ulonglong)uVar22);
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar10 + ((ulonglong)uVar36 * (ulonglong)uVar10 >> 0x20);
  uVar24 = (uint)(lVar3 + (ulonglong)uVar36 * (ulonglong)uVar22 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar24 = -((int)((ulonglong)uVar33 * (ulonglong)uVar22 >> 0x20) +
             (uint)(uVar24 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar30 < uVar37) +
            (uint)(uVar30 != 0));
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar24;
  uVar37 = (uint)lVar3;
  lVar4 = (ulonglong)uVar33 * (ulonglong)-uVar30 + ((ulonglong)uVar36 * (ulonglong)-uVar30 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar36 * (ulonglong)uVar24;
  uVar24 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar36 = (uint)lVar5 >> 0x1f | uVar30 * 2;
  uVar33 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar24 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar30 < uVar37)) * 2 | uVar30 >> 0x1f;
  uVar37 = (uint)((ulonglong)uVar33 * (ulonglong)uVar22);
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar10 + ((ulonglong)uVar36 * (ulonglong)uVar10 >> 0x20);
  uVar24 = (uint)(lVar3 + (ulonglong)uVar36 * (ulonglong)uVar22 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar24 = -((int)((ulonglong)uVar33 * (ulonglong)uVar22 >> 0x20) +
             (uint)(uVar24 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar30 < uVar37) +
            (uint)(uVar30 != 0));
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar24;
  uVar37 = (uint)lVar3;
  lVar4 = (ulonglong)uVar33 * (ulonglong)-uVar30 + ((ulonglong)uVar36 * (ulonglong)-uVar30 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar36 * (ulonglong)uVar24;
  uVar24 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar36 = (uint)lVar5 >> 0x1f | uVar30 * 2;
  uVar33 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar24 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar30 < uVar37)) * 2 | uVar30 >> 0x1f;
  uVar37 = (uint)((ulonglong)uVar33 * (ulonglong)uVar22);
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar10 + ((ulonglong)uVar36 * (ulonglong)uVar10 >> 0x20);
  uVar24 = (uint)(lVar3 + (ulonglong)uVar36 * (ulonglong)uVar22 >> 0x20);
  uVar30 = uVar37 + uVar24;
  uVar24 = -((int)((ulonglong)uVar33 * (ulonglong)uVar22 >> 0x20) +
             (uint)(uVar24 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar30 < uVar37) +
            (uint)(uVar30 != 0));
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar24;
  uVar37 = (uint)lVar3;
  lVar4 = (ulonglong)uVar33 * (ulonglong)-uVar30 + ((ulonglong)uVar36 * (ulonglong)-uVar30 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar36 * (ulonglong)uVar24;
  uVar24 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar36 = uVar37 + uVar24;
  uVar30 = (uint)lVar5 >> 0x1f | uVar36 * 2;
  uVar33 = b.hi._4_4_ << 0xf | (uint)b.hi >> 0x11;
  uVar34 = uVar30 - 1;
  uVar31 = (((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar24 < (uint)((ulonglong)lVar4 >> 0x20)) +
            (uint)(uVar36 < uVar37)) * 2 | uVar36 >> 0x1f) - (uint)(uVar30 == 0);
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product44@[???] */
  lVar3 = (ulonglong)uVar31 * (ulonglong)((uint)b.hi << 0xf);
  uVar37 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar31 * (ulonglong)uVar33;
  uVar24 = (uint)((ulonglong)lVar4 >> 0x20);
                    /* Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  lVar5 = (ulonglong)uVar31 * (ulonglong)uVar10;
  uVar30 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar6 = lVar3 + (ulonglong)uVar34 * (ulonglong)uVar33;
  uVar33 = (uint)lVar6;
  uVar36 = (uint)((ulonglong)lVar6 >> 0x20);
  bVar7 = uVar36 < uVar37;
  if (uVar36 == uVar37) {
    bVar7 = uVar33 < (uint)lVar3;
  }
  lVar3 = lVar4 + (ulonglong)uVar34 * (ulonglong)uVar10;
  lVar8 = lVar3 + (ulonglong)CONCAT14(bVar7,uVar36);
  uVar25 = (uint)lVar8;
  lVar6 = lVar5 + (ulonglong)uVar34 * (ulonglong)uVar22;
  uVar10 = (uint)lVar6;
  uVar36 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar37 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar38 = (uint)((ulonglong)lVar8 >> 0x20);
  bVar7 = uVar36 < uVar24;
  if (uVar36 == uVar24) {
    bVar7 = (uint)lVar3 < (uint)lVar4;
  }
  uVar24 = uVar37 + (int)((ulonglong)uVar31 * (ulonglong)uVar22);
  uVar27 = uVar38 + uVar10;
  uVar33 = uVar25 + (uVar33 + (int)((ulonglong)uVar34 * (ulonglong)((uint)b.hi << 0xf) >> 0x20) <
                    uVar33);
  bVar1 = uVar38 < uVar36;
  if (uVar38 == uVar36) {
    bVar1 = uVar25 < (uint)lVar3;
  }
  bVar2 = uVar37 < uVar30;
  if (uVar37 == uVar30) {
    bVar2 = uVar10 < (uint)lVar5;
  }
  uVar19 = (uint)bVar7 + (uint)bVar1;
  uVar20 = uVar27 + (uVar33 < uVar25);
  uVar36 = uVar19 + (uVar27 < uVar38);
  uVar10 = (uint)(uVar20 < uVar27);
  uVar30 = -(uVar20 + (uVar33 != 0));
  if (uVar33 < uVar25 == 0) {
    uVar10 = 0;
  }
  uVar25 = (uint)(uVar20 != 0);
  if (uVar20 == 0) {
    uVar25 = (uint)(uVar33 != 0);
  }
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product43@[???] */
  lVar3 = (ulonglong)uVar30 * (ulonglong)uVar31;
  uVar38 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)-uVar33 * (ulonglong)uVar31;
  uVar26 = uVar24 + uVar36 + uVar10;
  uVar20 = local_88[0x14] << 2;
  uVar27 = -uVar26 - uVar25;
  uVar37 = -((uint)bVar2 + (int)((ulonglong)uVar31 * (ulonglong)uVar22 >> 0x20) +
             (uint)(uVar24 < uVar37) +
             (uint)(uVar19 < bVar7) + (uint)(uVar36 < uVar19) + (uint)(uVar36 + uVar10 < uVar36) +
             (uint)(uVar26 < uVar24) + (uint)(uVar26 != 0) + (uint)(-uVar26 < uVar25));
  uVar24 = local_88[0x15] << 2 | local_88[0x14] >> 0x1e;
                    /* Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum3@[???] */
  uVar25 = local_88[0x15] >> 0x1e | (uint)b.lo << 2;
  uVar36 = local_a4 << 2 | (uint)b.lo >> 0x1e | 0x40000;
  local_a8 = local_a8 + (uVar16 - uVar12);
  local_c4 = (uint)((ulonglong)lVar4 >> 0x20);
  local_bc = (int)((ulonglong)-uVar33 * (ulonglong)uVar34 >> 0x20);
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  lVar5 = (ulonglong)uVar37 * (ulonglong)uVar34;
  lVar6 = (ulonglong)uVar27 * (ulonglong)uVar31;
  uVar12 = (uint)lVar6;
  uVar16 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar6 = (ulonglong)uVar37 * (ulonglong)uVar31;
  lVar8 = lVar3 + (ulonglong)uVar27 * (ulonglong)uVar34;
  uVar10 = (uint)lVar8;
  lVar9 = (ulonglong)uVar30 * (ulonglong)uVar34 + lVar4;
  uVar30 = (uint)lVar9;
  uVar22 = (uint)((ulonglong)lVar9 >> 0x20);
  uVar37 = uVar12 + (int)lVar5;
  uVar33 = uVar10 + uVar22;
  uVar12 = (uint)(uVar37 < uVar12);
  uVar31 = (uint)((ulonglong)lVar8 >> 0x20);
  bVar7 = uVar22 < local_c4;
  if (uVar22 == local_c4) {
    bVar7 = uVar30 < (uint)lVar4;
  }
  bVar1 = uVar31 < uVar38;
  if (uVar31 == uVar38) {
    bVar1 = uVar10 < (uint)lVar3;
  }
  uVar38 = uVar31 + bVar7 + (uint)(uVar33 < uVar10);
  uVar34 = uVar33 + (uVar30 + local_bc < uVar30);
  uVar37 = uVar38 + uVar37;
  uVar22 = uVar16 + (int)((ulonglong)lVar5 >> 0x20) + uVar12;
  uVar27 = uVar34 - 2;
  uVar30 = (uint)(uVar38 < uVar31);
  if (uVar38 == uVar31) {
    uVar30 = (uint)(uVar33 < uVar10);
  }
  uVar31 = uVar22 + (int)lVar6;
  uVar30 = bVar1 + uVar30;
  uVar26 = uVar37 + (uVar34 < uVar33);
  uVar38 = uVar30 + (uVar37 < uVar38);
  uVar35 = uVar38 + uVar31;
  uVar19 = (uVar26 + (uVar27 < uVar34)) - 1;
  uVar10 = (uint)(uVar22 < uVar16);
  if (uVar22 == uVar16) {
    uVar10 = uVar12;
  }
  uVar12 = (uint)((ulonglong)uVar27 * (ulonglong)uVar25);
  uVar16 = (uint)((ulonglong)uVar27 * (ulonglong)uVar25 >> 0x20);
  uVar28 = (uint)((ulonglong)uVar27 * (ulonglong)uVar24);
  uVar29 = (uint)((ulonglong)uVar27 * (ulonglong)uVar24 >> 0x20);
  uVar37 = (uint)(uVar26 < uVar37);
  if (uVar34 < uVar33 == 0) {
    uVar37 = 0;
  }
  uVar37 = uVar35 + uVar37;
  uVar21 = uVar12 + (int)((ulonglong)uVar19 * (ulonglong)uVar24);
  uVar33 = (uint)((ulonglong)uVar27 * (ulonglong)uVar36);
  uVar14 = (uint)((ulonglong)uVar27 * (ulonglong)uVar36 >> 0x20);
  uVar18 = (uint)(uVar21 < uVar12);
  uVar12 = (uint)(uVar19 < uVar26);
  if (uVar19 == uVar26) {
    uVar12 = (uint)(uVar27 < uVar34);
  }
  uVar26 = (uint)(uVar28 + (int)((ulonglong)uVar19 * (ulonglong)uVar20) < uVar28);
  uVar27 = uVar16 + (int)((ulonglong)uVar19 * (ulonglong)uVar24 >> 0x20) + uVar18;
  uVar12 = (uVar37 - 1) + uVar12;
  uVar34 = uVar29 + (int)((ulonglong)uVar19 * (ulonglong)uVar20 >> 0x20) + uVar26;
  uVar10 = (((uint)(uVar30 < bVar1) + (uint)(uVar38 < uVar30) +
             uVar10 + (int)((ulonglong)lVar6 >> 0x20) + (uint)(uVar31 < uVar22) +
             (uint)(uVar35 < uVar38) + (uint)(uVar37 < uVar35)) - (uint)(uVar37 == 0)) +
           (uint)(uVar12 < uVar37 - 1);
  uVar37 = (uint)((ulonglong)uVar24 * (ulonglong)uVar10);
  uVar30 = (uint)((ulonglong)uVar24 * (ulonglong)uVar10 >> 0x20);
  uVar28 = uVar33 + (int)((ulonglong)uVar19 * (ulonglong)uVar25);
  uVar35 = uVar37 + (int)((ulonglong)uVar19 * (ulonglong)uVar36);
  uVar22 = (uint)(uVar35 < uVar37);
  uVar31 = uVar28 + (int)((ulonglong)uVar20 * (ulonglong)uVar10);
  uVar38 = uVar35 + (int)((ulonglong)uVar12 * (ulonglong)uVar25);
  uVar37 = (uint)(uVar34 < uVar29);
  if (uVar34 == uVar29) {
    uVar37 = uVar26;
  }
  uVar26 = (uint)(uVar27 < uVar16);
  if (uVar27 == uVar16) {
    uVar26 = uVar18;
  }
  uVar33 = (uint)(uVar28 < uVar33);
  lVar3 = (ulonglong)uVar12 * (ulonglong)uVar20 + CONCAT44(uVar27,uVar21);
  lVar4 = lVar3 + CONCAT44(uVar37,uVar34);
  uVar18 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar34 = uVar14 + (int)((ulonglong)uVar19 * (ulonglong)uVar25 >> 0x20) + uVar33;
  uVar29 = uVar30 + (int)((ulonglong)uVar19 * (ulonglong)uVar36 >> 0x20) + uVar22;
  uVar37 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar19 = uVar34 + (int)((ulonglong)uVar20 * (ulonglong)uVar10 >> 0x20) + (uint)(uVar31 < uVar28);
  uVar16 = (uint)(uVar34 < uVar14);
  if (uVar34 == uVar14) {
    uVar16 = uVar33;
  }
  uVar20 = (uint)((ulonglong)uVar12 * (ulonglong)uVar36);
  uVar33 = (uint)((ulonglong)uVar12 * (ulonglong)uVar36 >> 0x20);
  bVar7 = uVar18 < uVar27;
  if (uVar18 == uVar27) {
    bVar7 = (uint)lVar3 < uVar21;
  }
  uVar27 = (uint)(uVar29 < uVar30);
  if (uVar29 == uVar30) {
    uVar27 = uVar22;
  }
  uVar21 = uVar29 + (int)((ulonglong)uVar12 * (ulonglong)uVar25 >> 0x20) + (uint)(uVar38 < uVar35);
  uVar32 = uVar38 + uVar26 + bVar7;
  uVar14 = uVar21 + (uVar26 + bVar7 < uVar26) + (uint)(uVar32 < uVar38);
  uVar22 = uVar31 + (int)((ulonglong)uVar12 * (ulonglong)uVar24);
  uVar26 = uVar20 + (int)((ulonglong)uVar25 * (ulonglong)uVar10);
  uVar30 = (uint)(uVar21 < uVar29);
  if (uVar21 == uVar29) {
    uVar30 = (uint)(uVar38 < uVar35);
  }
  uVar35 = (uint)(uVar14 < uVar21);
  if (uVar14 == uVar21) {
    uVar35 = (uint)(uVar32 < uVar38);
  }
  uVar29 = uVar14 + uVar26;
  uVar20 = (uint)(uVar26 < uVar20);
  uVar38 = (uint)(uVar22 < uVar31);
  uVar30 = uVar27 + uVar30;
  bVar7 = uVar37 < uVar18;
  if (uVar37 == uVar18) {
    bVar7 = (uint)lVar4 < (uint)lVar3;
  }
  uVar18 = uVar30 + (int)((ulonglong)uVar36 * (ulonglong)uVar10);
  uVar37 = (uint)bVar7 + (uint)(uVar37 + uVar22 < uVar37);
  uVar35 = uVar18 + uVar35;
  uVar25 = uVar33 + (int)((ulonglong)uVar25 * (ulonglong)uVar10 >> 0x20) + uVar20;
  uVar24 = uVar19 + (int)((ulonglong)uVar12 * (ulonglong)uVar24 >> 0x20) + uVar38;
  uVar26 = uVar35 + uVar25;
  uVar22 = uVar32 + uVar24;
  uVar12 = (uint)(uVar25 < uVar33);
  if (uVar25 == uVar33) {
    uVar12 = uVar20;
  }
  uVar20 = uVar26 + (uVar29 < uVar14);
  uVar33 = uVar22 + uVar37;
  uVar25 = (uint)(uVar24 < uVar19);
  if (uVar24 == uVar19) {
    uVar25 = uVar38;
  }
  uVar24 = (uint)(uVar19 < uVar34);
  if (uVar19 == uVar34) {
    uVar24 = (uint)(uVar31 < uVar28);
  }
  uVar24 = uVar16 + uVar24;
  uVar31 = uVar20 + (uint)(uVar24 < uVar16) + (uint)(uVar24 + uVar25 < uVar24);
  uVar24 = uVar29 + uVar24 + uVar25 + (uint)(uVar22 < uVar32);
  uVar16 = (uint)(uVar24 < uVar29);
  if (uVar24 == uVar29) {
    uVar16 = (uint)(uVar22 < uVar32);
  }
  uVar16 = uVar31 + uVar16;
  uVar37 = uVar24 + (uVar37 < bVar7) + (uint)(uVar33 < uVar22);
  uVar34 = (uint)(uVar37 < uVar24);
  if (uVar37 == uVar24) {
    uVar34 = (uint)(uVar33 < uVar22);
  }
  uVar34 = uVar16 + uVar34;
  uVar16 = (uint)(uVar30 < uVar27) + (int)((ulonglong)uVar36 * (ulonglong)uVar10 >> 0x20) +
           (uint)(uVar18 < uVar30) + (uint)(uVar35 < uVar18) + uVar12 + (uint)(uVar26 < uVar35) +
           (uint)(uVar20 < uVar26) + (uint)(uVar31 < uVar20) + (uint)(uVar16 < uVar31) +
           (uint)(uVar34 < uVar16);
  if (uVar34 == 0 && uVar16 == 0x20000 || uVar16 >> 0x11 != 0) {
    uVar12 = uVar16 * -0x80000000;
    uVar16 = uVar16 >> 1;
    uVar33 = uVar33 >> 1 | uVar37 * -0x80000000;
    uVar37 = uVar37 >> 1 | uVar34 * -0x80000000;
    uVar34 = uVar34 >> 1 | uVar12;
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product14@[???] */
    iVar11 = (int)((ulonglong)uVar33 * (ulonglong)(uint)b.hi);
    lVar3 = (ulonglong)uVar37 * (ulonglong)(uint)b.hi;
    uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
    lVar5 = (ulonglong)uVar37 * (ulonglong)b.hi._4_4_ + (ulonglong)uVar34 * (ulonglong)(uint)b.hi +
            (ulonglong)uVar33 * (ulonglong)in_stack_00000020;
    lVar4 = (ulonglong)uVar33 * (ulonglong)b.hi._4_4_ + lVar3;
    uVar22 = (uint)lVar4;
    uVar36 = uVar22 + (int)((ulonglong)uVar33 * (ulonglong)(uint)b.hi >> 0x20);
    uVar10 = (uint)((ulonglong)lVar4 >> 0x20);
    iVar23 = uVar36 + (iVar11 != 0);
    uVar24 = uVar10 + (int)lVar5;
    uVar30 = (uVar36 < uVar22) + uVar24;
    bVar7 = uVar10 < uVar12;
    if (uVar10 == uVar12) {
      bVar7 = uVar22 < (uint)lVar3;
    }
    uVar12 = (uint)(uVar36 != 0);
    if (uVar36 == 0) {
      uVar12 = (uint)(iVar11 != 0);
    }
    uVar31 = -uVar30 - uVar12;
    iVar17 = ((local_88[0x14] * 0x10000 -
              (uVar33 * local_88[0xf] + (uint)b.hi * uVar16 + b.hi._4_4_ * uVar34 +
               uVar37 * in_stack_00000020 +
               (uint)bVar7 + (int)((ulonglong)lVar5 >> 0x20) + (uint)(uVar24 < uVar10) +
              (uint)(uVar30 < (uVar36 < uVar22)))) - (uint)(uVar30 != 0)) - (uint)(-uVar30 < uVar12)
    ;
  }
  else {
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???] */
    iVar11 = (int)((ulonglong)uVar33 * (ulonglong)(uint)b.hi);
    local_a8 = local_a8 + -1;
    lVar3 = (ulonglong)uVar37 * (ulonglong)(uint)b.hi;
    uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
    lVar4 = (ulonglong)uVar33 * (ulonglong)b.hi._4_4_ + lVar3;
    uVar30 = (uint)lVar4;
    uVar24 = uVar30 + (int)((ulonglong)uVar33 * (ulonglong)(uint)b.hi >> 0x20);
    uVar10 = (uint)((ulonglong)lVar4 >> 0x20);
    iVar23 = uVar24 + (iVar11 != 0);
    bVar7 = uVar10 < uVar12;
    if (uVar10 == uVar12) {
      bVar7 = uVar30 < (uint)lVar3;
    }
    lVar3 = (ulonglong)uVar37 * (ulonglong)b.hi._4_4_ +
            (ulonglong)uVar33 * (ulonglong)in_stack_00000020 +
            (ulonglong)uVar34 * (ulonglong)(uint)b.hi + (ulonglong)CONCAT14(bVar7,uVar10);
    uVar12 = (uint)(uVar24 < uVar30) + (int)lVar3;
    uVar31 = (uint)(uVar24 != 0);
    if (uVar24 == 0) {
      uVar31 = (uint)(iVar11 != 0);
    }
    iVar17 = ((local_88[0x14] * 0x20000 -
              ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar12 < (uVar24 < uVar30)) +
              (uint)b.hi * uVar16 + uVar33 * local_88[0xf] + uVar37 * in_stack_00000020 +
              b.hi._4_4_ * uVar34)) - (uint)(uVar12 != 0)) - (uint)(-uVar12 < uVar31);
    uVar31 = -uVar12 - uVar31;
  }
  if (local_a8 < 0x4000) {
    uVar24 = -iVar23;
    uVar12 = -iVar11;
    if (local_a8 < -0x3ffe) {
      if (local_a8 + 0x3fff == 0) {
                    /* Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u1 round@[???] */
        uVar30 = iVar17 << 1 | uVar31 >> 0x1f;
        uVar24 = uVar31 << 1 | uVar24 >> 0x1f;
        uVar12 = iVar23 * -2 | uVar12 >> 0x1f;
        bVar7 = b.hi._4_4_ < uVar12;
        if (uVar12 == b.hi._4_4_) {
          bVar7 = (uint)b.hi < (uint)(iVar11 * -2);
        }
        uVar12 = uVar30 ^ local_88[0xf];
        bVar1 = local_88[0xf] < uVar30;
        if (uVar12 == 0) {
          bVar1 = in_stack_00000020 < uVar24;
        }
        if (uVar24 == in_stack_00000020 && uVar12 == 0) {
          bVar1 = bVar7;
        }
        uVar24 = (uint)(uVar33 + bVar1 < uVar33);
        b.hi._4_4_ = uVar37 + uVar24;
        uVar12 = (uint)(b.hi._4_4_ < uVar37);
        if (uVar24 == 0) {
          uVar12 = 0;
        }
        b.lo._0_4_ = uVar34 + uVar12;
        uVar16 = (uVar16 & 0xffff) + (uint)((uint)b.lo < uVar34);
        if ((uint)b.lo == 0 && uVar16 == 0x10000 || uVar16 >> 0x10 != 0) {
          b.lo._0_4_ = 0;
          uVar15 = uVar15 | 0x10000;
          b.hi._0_4_ = 0;
          b.hi._4_4_ = 0;
        }
        else {
          uVar15 = uVar16 | uVar15;
          b.hi._0_4_ = uVar33 + bVar1;
        }
      }
      else {
                    /* Unresolved local var: u7 shiftAmount@[???]
                       Unresolved local var: bool shouldRound@[???]
                       Unresolved local var: u128 roundedQuotient@[???]
                       Unresolved local var: u128 denormQuotient@[???] */
        uVar30 = 2 - local_a8;
        if ((uVar30 & 0x7f) < 0x71) {
          local_88[7] = 0;
          local_88[6] = 0;
          local_88[5] = 0;
          local_88[4] = 0;
          uVar24 = uVar31 << 1 | uVar24 >> 0x1f;
          uVar12 = iVar23 * -2 | uVar12 >> 0x1f;
          bVar7 = b.hi._4_4_ < uVar12;
          if (uVar12 == b.hi._4_4_) {
            bVar7 = (uint)b.hi < (uint)(iVar11 * -2);
          }
          uVar12 = iVar17 << 1 | uVar31 >> 0x1f;
          uVar10 = uVar12 ^ local_88[0xf];
          bVar1 = local_88[0xf] < uVar12;
          if (uVar10 == 0) {
            bVar1 = in_stack_00000020 < uVar24;
          }
          if (uVar24 == in_stack_00000020 && uVar10 == 0) {
            bVar1 = bVar7;
          }
          uVar24 = (uVar30 & 0x60) >> 3;
          uVar10 = uVar30 & 0x1f ^ 0x1f;
          uVar22 = (uint)(uVar33 + bVar1 < uVar33);
          local_88[0] = uVar33 + bVar1;
          local_88[1] = uVar37 + uVar22;
          uVar12 = (uint)(local_88[1] < uVar37);
          if (uVar22 == 0) {
            uVar12 = 0;
          }
          local_88[2] = uVar34 + uVar12;
          local_88[3] = uVar16 + (uVar34 + uVar12 < uVar34);
          uVar12 = *(uint *)((int)local_88 + uVar24 + 8);
          uVar37 = *(uint *)((int)local_88 + uVar24 + 4);
          uVar16 = *(uint *)((int)local_88 + uVar24 + 0xc);
          b.lo._0_4_ = uVar12 >> (uVar30 & 0x1f) | (uVar16 << 1) << uVar10;
          uVar15 = uVar16 >> (uVar30 & 0x1f) & 0xffff | uVar15;
          b.hi._0_4_ = *(uint *)((int)local_88 + uVar24) >> (uVar30 & 0x1f) |
                       (uVar37 << 1) << uVar10;
          b.hi._4_4_ = uVar37 >> (uVar30 & 0x1f) | (uVar12 << 1) << uVar10;
        }
        else {
          b.lo._0_4_ = 0;
          b.hi._0_4_ = 0;
          b.hi._4_4_ = 0;
        }
      }
    }
    else {
                    /* Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u1 round@[???] */
      uVar12 = iVar23 * -2 | uVar12 >> 0x1f;
      uVar10 = uVar31 << 1 | uVar24 >> 0x1f;
      uVar24 = iVar17 << 1 | uVar31 >> 0x1f;
      uVar30 = uVar24 ^ local_88[0xf];
      bVar7 = uVar12 < b.hi._4_4_;
      if (uVar12 == b.hi._4_4_) {
        bVar7 = (uint)(iVar11 * -2) < (uint)b.hi;
      }
      bVar1 = uVar24 < local_88[0xf];
      if (uVar30 == 0) {
        bVar1 = uVar10 < in_stack_00000020;
      }
      if (uVar10 == in_stack_00000020 && uVar30 == 0) {
        bVar1 = bVar7;
      }
      b.hi._0_4_ = uVar33 + (bVar1 ^ 1);
      uVar24 = (uint)((uint)b.hi < uVar33);
      b.hi._4_4_ = uVar37 + uVar24;
      uVar12 = (uint)(b.hi._4_4_ < uVar37);
      if (uVar24 == 0) {
        uVar12 = 0;
      }
      b.lo._0_4_ = uVar34 + uVar12;
      uVar15 = (uVar16 & 0xffff | (local_a8 + 0x3fff) * 0x10000) + (uint)((uint)b.lo < uVar34) |
               uVar15;
    }
  }
  else {
    b.lo._0_4_ = 0;
    uVar15 = uVar15 | 0x7fff0000;
    b.hi._0_4_ = 0;
    b.hi._4_4_ = 0;
  }
LAB_00063bac:
  puVar13[2] = (uint)b.lo;
  *puVar13 = (uint)b.hi;
  puVar13[3] = uVar15;
  puVar13[1] = b.hi._4_4_;
  return;
}

