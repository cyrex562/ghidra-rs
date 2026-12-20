
void __divxf3(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  bool bVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  bool bVar7;
  bool bVar8;
  longlong lVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  ushort uVar14;
  uint *puVar15;
  uint uVar16;
  ushort uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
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
  ushort in_stack_00000020;
  int local_78;
  uint local_58 [12];
  
  local_58[9] = a._12_4_;
  local_58[8] = a._8_4_;
  puVar15 = (uint *)a.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar12 = 0;
                    /* Unresolved local var: i32 scale@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u80 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 aSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 q63b@[???]
                       Unresolved local var: u64 recip64@[???]
                       Unresolved local var: u64 correction64@[???]
                       Unresolved local var: u128 reciprocal@[???]
                       Unresolved local var: u64 cLo@[???]
                       Unresolved local var: u128 correction@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u128 quotient128@[???]
                       Unresolved local var: u64 quotient@[???]
                       Unresolved local var: u64 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar29 = (ushort)b.mantissa & 0x7fff;
  uVar14 = in_stack_00000020 ^ (ushort)b.mantissa;
  uVar31 = in_stack_00000020 & 0x7fff;
  uVar17 = uVar14 & 0x8000;
  if (((uVar29 - 0x7fff & 0xfffe) >> 1 < 0x4001) || ((uVar31 - 0x7fff & 0xfffe) >> 1 < 0x4001)) {
    bVar8 = -1 < (int)local_58[9];
    if (local_58[9] == 0x80000000) {
      bVar8 = local_58[8] == 0;
    }
    bVar7 = uVar29 < 0x7fff;
    if ((uVar29 ^ 0x7fff) == 0) {
      bVar7 = bVar8;
    }
    if (!bVar7) {
      local_58[9] = local_58[9] | 0x40000000;
      b._8_4_ = local_58[8];
      uVar17 = (ushort)b.mantissa;
      goto LAB_000647c0;
    }
    uVar12 = uVar31 ^ 0x7fff;
    bVar8 = -1 < (int)b._12_4_;
    if (b._12_4_ == -0x80000000) {
      bVar8 = b._8_4_ == 0;
    }
    bVar7 = uVar31 < 0x7fff;
    if (uVar12 == 0) {
      bVar7 = bVar8;
    }
    if (!bVar7) {
      local_58[9] = b._12_4_ | 0x40000000;
      uVar17 = in_stack_00000020;
      goto LAB_000647c0;
    }
    if ((local_58[8] == 0 && (uVar29 ^ 0x7fff) == 0) && local_58[9] == 0x80000000) {
      bVar8 = b._8_4_ == 0;
      b._8_4_ = 0;
      if ((bVar8 && uVar12 == 0) && b._12_4_ == -0x80000000) {
        local_58[9] = 0xc0000000;
        uVar17 = 0x7fff;
      }
      else {
        uVar17 = uVar14 | 0x7fff;
        local_58[9] = 0x80000000;
      }
      goto LAB_000647c0;
    }
    if ((b._8_4_ == 0 && uVar12 == 0) && b._12_4_ == -0x80000000) {
      b._8_4_ = 0;
      local_58[9] = 0;
      goto LAB_000647c0;
    }
    if ((local_58[8] == 0 && ((ushort)b.mantissa & 0x7fff) == 0) && local_58[9] == 0) {
      if ((b._8_4_ == 0 && (in_stack_00000020 & 0x7fff) == 0) && b._12_4_ == 0) {
        local_58[9] = 0xc0000000;
        b._8_4_ = 0;
        uVar17 = 0x7fff;
      }
      else {
        b._8_4_ = 0;
        local_58[9] = 0;
      }
      goto LAB_000647c0;
    }
    if ((b._8_4_ == 0 && (in_stack_00000020 & 0x7fff) == 0) && b._12_4_ == 0) {
      uVar17 = uVar14 | 0x7fff;
      local_58[9] = 0x80000000;
      b._8_4_ = 0;
      goto LAB_000647c0;
    }
    local_78 = 0;
    if (((ushort)b.mantissa & 0x7fff) == 0 && -1 < (int)local_58[9]) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      local_58[0xb] = 0;
      local_58[10] = 0;
      local_58[7] = 0;
      local_58[6] = 0;
      local_58[5] = 0;
      local_58[4] = 0;
      uVar12 = LZCOUNT(local_58[8]) + 0x20;
      if (local_58[9] != 0) {
        uVar12 = LZCOUNT(local_58[9]);
      }
      uVar11 = uVar12 & 0x1f ^ 0x1f;
      iVar2 = -(uVar12 >> 3 & 0xc);
      uVar16 = *(uint *)((int)local_58 + iVar2 + 0x24);
      uVar10 = *(uint *)((int)local_58 + iVar2 + 0x20);
      local_78 = 1 - uVar12;
      local_58[8] = uVar10 << (uVar12 & 0x1f);
      local_58[9] = uVar16 << (uVar12 & 0x1f) | (uVar10 >> 1) >> uVar11;
      uVar16 = (*(int *)((int)local_58 + iVar2 + 0x28) << (uVar12 & 0x1f) | (uVar16 >> 1) >> uVar11)
               & 0xffff;
    }
    else {
      uVar16 = 0;
    }
    if ((in_stack_00000020 & 0x7fff) == 0 && -1 < (int)b._12_4_) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      local_58[0] = b._8_4_;
      local_58[1] = b._12_4_;
      local_58[3] = 0;
      local_58[2] = 0;
      uVar12 = LZCOUNT(b._8_4_) + 0x20;
      if (b._12_4_ != 0) {
        uVar12 = LZCOUNT(b._12_4_);
      }
      uVar11 = uVar12 & 0x1f ^ 0x1f;
      iVar2 = -(uVar12 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_58 + iVar2 + 4);
      b._8_4_ = *(uint *)((int)local_58 + iVar2) << (uVar12 & 0x1f);
      b._12_4_ = uVar10 << (uVar12 & 0x1f) | (*(uint *)((int)local_58 + iVar2) >> 1) >> uVar11;
      local_78 = uVar12 + local_78 + -1;
      uVar12 = (*(int *)((int)local_58 + iVar2 + 8) << (uVar12 & 0x1f) | (uVar10 >> 1) >> uVar11) &
               0xffff;
    }
    else {
      uVar12 = 0;
    }
  }
  else {
    uVar16 = 0;
    local_78 = 0;
  }
  uVar19 = 0xf9de6484 - b._8_4_;
  uVar10 = 0x7504f333 - (b._12_4_ + (uint)(0xf9de6484 < (uint)b._8_4_));
  uVar11 = (uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar10);
  lVar3 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar19 +
          ((ulonglong)(uint)b._8_4_ * (ulonglong)uVar19 >> 0x20);
  uVar20 = (uint)(lVar3 + (ulonglong)(uint)b._8_4_ * (ulonglong)uVar10 >> 0x20);
  uVar22 = uVar11 + uVar20;
  uVar32 = uVar22 + (int)((ulonglong)uVar19 * (ulonglong)uVar12);
  uVar11 = -((int)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar10 >> 0x20) +
             (uint)(uVar20 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar22 < uVar11) +
             (int)((ulonglong)uVar19 * (ulonglong)uVar12 >> 0x20) + uVar10 * uVar12 +
             (uint)(uVar32 < uVar22) + (uint)(uVar32 != 0));
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar19 + ((ulonglong)-uVar32 * (ulonglong)uVar19 >> 0x20);
  lVar4 = (ulonglong)-uVar32 * (ulonglong)uVar10 + lVar3;
  uVar19 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar10 +
          (ulonglong)CONCAT14(uVar19 < (uint)((ulonglong)lVar3 >> 0x20),uVar19);
  uVar11 = (uint)lVar3;
  uVar19 = (uint)lVar4 >> 0x1f | uVar11 * 2;
  uVar20 = (int)((ulonglong)lVar3 >> 0x20) * 2 | uVar11 >> 0x1f;
  uVar11 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)b._12_4_);
  lVar3 = (ulonglong)uVar20 * (ulonglong)(uint)b._8_4_ +
          ((ulonglong)uVar19 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar32 = (uint)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_ + lVar3 >> 0x20);
  uVar10 = uVar11 + uVar32;
  uVar22 = uVar10 + (int)((ulonglong)uVar12 * (ulonglong)uVar19);
  uVar10 = -((int)((ulonglong)uVar20 * (ulonglong)(uint)b._12_4_ >> 0x20) +
             (uint)(uVar32 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar10 < uVar11) +
             (int)((ulonglong)uVar12 * (ulonglong)uVar19 >> 0x20) + uVar12 * uVar20 +
             (uint)(uVar22 < uVar10) + (uint)(uVar22 != 0));
  lVar3 = (ulonglong)uVar20 * (ulonglong)uVar10;
  uVar11 = (uint)lVar3;
  lVar4 = (ulonglong)uVar20 * (ulonglong)-uVar22 + ((ulonglong)uVar19 * (ulonglong)-uVar22 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar19 * (ulonglong)uVar10;
  uVar10 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = uVar11 + uVar10;
  uVar20 = (uint)lVar5 >> 0x1f | uVar19 * 2;
  uVar19 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar10 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar19 < uVar11)) * 2 | uVar19 >> 0x1f;
  uVar11 = (uint)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_);
  lVar3 = (ulonglong)uVar19 * (ulonglong)(uint)b._8_4_ +
          ((ulonglong)uVar20 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar32 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)b._12_4_ + lVar3 >> 0x20);
  uVar10 = uVar11 + uVar32;
  uVar22 = uVar10 + (int)((ulonglong)uVar12 * (ulonglong)uVar20);
  uVar10 = -((int)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_ >> 0x20) +
             (uint)(uVar32 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar10 < uVar11) +
             (int)((ulonglong)uVar12 * (ulonglong)uVar20 >> 0x20) + uVar12 * uVar19 +
             (uint)(uVar22 < uVar10) + (uint)(uVar22 != 0));
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar10;
  uVar11 = (uint)lVar3;
  lVar4 = (ulonglong)uVar19 * (ulonglong)-uVar22 + ((ulonglong)uVar20 * (ulonglong)-uVar22 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar20 * (ulonglong)uVar10;
  uVar10 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = uVar11 + uVar10;
  uVar20 = (uint)lVar5 >> 0x1f | uVar19 * 2;
  uVar19 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar10 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar19 < uVar11)) * 2 | uVar19 >> 0x1f;
  uVar11 = (uint)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_);
  lVar3 = (ulonglong)uVar19 * (ulonglong)(uint)b._8_4_ +
          ((ulonglong)uVar20 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar32 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)b._12_4_ + lVar3 >> 0x20);
  uVar10 = uVar11 + uVar32;
  uVar22 = uVar10 + (int)((ulonglong)uVar12 * (ulonglong)uVar20);
  uVar10 = -((int)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_ >> 0x20) +
             (uint)(uVar32 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar10 < uVar11) +
             (int)((ulonglong)uVar12 * (ulonglong)uVar20 >> 0x20) + uVar12 * uVar19 +
             (uint)(uVar22 < uVar10) + (uint)(uVar22 != 0));
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar10;
  uVar11 = (uint)lVar3;
  lVar4 = (ulonglong)uVar19 * (ulonglong)-uVar22 + ((ulonglong)uVar20 * (ulonglong)-uVar22 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar20 * (ulonglong)uVar10;
  uVar10 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = uVar11 + uVar10;
  uVar20 = (uint)lVar5 >> 0x1f | uVar19 * 2;
  uVar19 = ((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar10 < (uint)((ulonglong)lVar4 >> 0x20)) +
           (uint)(uVar19 < uVar11)) * 2 | uVar19 >> 0x1f;
  uVar11 = (uint)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_);
  lVar3 = (ulonglong)uVar19 * (ulonglong)(uint)b._8_4_ +
          ((ulonglong)uVar20 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar32 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)b._12_4_ + lVar3 >> 0x20);
  uVar10 = uVar11 + uVar32;
  uVar22 = uVar10 + (int)((ulonglong)uVar12 * (ulonglong)uVar20);
  uVar10 = -((int)((ulonglong)uVar19 * (ulonglong)(uint)b._12_4_ >> 0x20) +
             (uint)(uVar32 < (uint)((ulonglong)lVar3 >> 0x20)) + (uint)(uVar10 < uVar11) +
             (int)((ulonglong)uVar12 * (ulonglong)uVar20 >> 0x20) + uVar12 * uVar19 +
             (uint)(uVar22 < uVar10) + (uint)(uVar22 != 0));
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar10;
  uVar11 = (uint)lVar3;
  lVar4 = (ulonglong)uVar19 * (ulonglong)-uVar22 + ((ulonglong)uVar20 * (ulonglong)-uVar22 >> 0x20);
  lVar5 = lVar4 + (ulonglong)uVar20 * (ulonglong)uVar10;
  uVar19 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar20 = uVar11 + uVar19;
  uVar10 = (uint)lVar5 >> 0x1f | uVar20 * 2;
  uVar22 = uVar10 - 1;
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  iVar2 = (int)((ulonglong)uVar22 * (ulonglong)(uint)b._8_4_);
  uVar32 = (((int)((ulonglong)lVar3 >> 0x20) + (uint)(uVar19 < (uint)((ulonglong)lVar4 >> 0x20)) +
            (uint)(uVar20 < uVar11)) * 2 | uVar20 >> 0x1f) - (uint)(uVar10 == 0);
  lVar3 = (ulonglong)uVar32 * (ulonglong)(uint)b._8_4_;
  uVar11 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar19 = -iVar2;
  uVar24 = (uint)(iVar2 != 0);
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
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???] */
  lVar4 = (ulonglong)uVar19 * (ulonglong)uVar32;
  uVar10 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = lVar3 + (ulonglong)uVar22 * (ulonglong)(uint)b._12_4_;
  uVar23 = (uint)lVar5;
  uVar25 = uVar23 + (int)((ulonglong)uVar22 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar27 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar20 = (uint)(uVar25 != 0);
  if (uVar25 == 0) {
    uVar20 = uVar24;
  }
  uVar24 = -(uVar25 + uVar24);
  uVar13 = uVar27 + (int)((ulonglong)uVar32 * (ulonglong)(uint)b._12_4_);
  bVar8 = uVar27 < uVar11;
  if (uVar27 == uVar11) {
    bVar8 = uVar23 < (uint)lVar3;
  }
  uVar25 = uVar13 + (uVar25 < uVar23);
  uVar26 = -uVar25 - uVar20;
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
  lVar3 = (ulonglong)uVar26 * (ulonglong)uVar22;
  lVar5 = (ulonglong)uVar24 * (ulonglong)uVar32;
  uVar23 = (uint)lVar5;
  uVar11 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar27 = -((uint)bVar8 + (int)((ulonglong)uVar32 * (ulonglong)(uint)b._12_4_ >> 0x20) +
             (uint)(uVar13 < uVar27) + (uint)(uVar25 < uVar13) + (uint)(uVar25 != 0) +
            (uint)(-uVar25 < uVar20));
  lVar5 = (ulonglong)uVar27 * (ulonglong)uVar22;
  lVar6 = (ulonglong)uVar26 * (ulonglong)uVar32;
  uVar20 = (uint)lVar6;
  uVar25 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar6 = (ulonglong)uVar27 * (ulonglong)uVar32;
  lVar9 = lVar4 + (ulonglong)uVar24 * (ulonglong)uVar22;
  uVar32 = (uint)lVar9;
  uVar24 = uVar23 + (int)lVar3;
  uVar13 = (uVar16 & 0x3fff) << 2 | local_58[9] >> 0x1e;
  uVar27 = (uint)((ulonglong)lVar9 >> 0x20);
  uVar16 = local_58[8] << 2;
  uVar26 = uVar24 + uVar27;
  uVar30 = local_58[9] << 2 | local_58[8] >> 0x1e;
  bVar8 = uVar27 < uVar10;
  if (uVar27 == uVar10) {
    bVar8 = uVar32 < (uint)lVar4;
  }
  uVar18 = (uint)(uVar24 < uVar23);
  uVar22 = uVar26 + (uVar32 + (int)((ulonglong)uVar19 * (ulonglong)uVar22 >> 0x20) < uVar32);
  uVar32 = uVar20 + (int)lVar5;
  uVar27 = uVar11 + (int)((ulonglong)lVar3 >> 0x20) + uVar18;
  uVar33 = uVar22 - 2;
                    /* Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 sum3@[???] */
  lVar3 = (ulonglong)uVar33 * (ulonglong)uVar13;
  uVar10 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar23 = uVar27 + bVar8 + (uint)(uVar26 < uVar24);
  lVar4 = (ulonglong)uVar33 * (ulonglong)uVar30;
  uVar19 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar28 = uVar23 + uVar32;
  uVar32 = (uint)(uVar32 < uVar20);
  uVar34 = uVar28 + (uVar22 < uVar26);
  uVar20 = (uint)(uVar23 < uVar27);
  if (uVar23 == uVar27) {
    uVar20 = (uint)(uVar26 < uVar24);
  }
  uVar24 = (uint)(uVar34 < uVar28);
  uVar21 = (uVar34 + (uVar33 < uVar22)) - 1;
  if (uVar22 < uVar26 == 0) {
    uVar24 = 0;
  }
  uVar26 = (uint)(uVar27 < uVar11);
  if (uVar27 == uVar11) {
    uVar26 = uVar18;
  }
  uVar11 = (uint)(uVar21 < uVar34);
  if (uVar21 == uVar34) {
    uVar11 = (uint)(uVar33 < uVar22);
  }
  uVar20 = uVar26 + uVar20;
  uVar27 = uVar25 + (int)((ulonglong)lVar5 >> 0x20) + uVar32;
  uVar23 = uVar20 + (uVar28 < uVar23);
  uVar18 = uVar27 + (int)lVar6;
  uVar28 = uVar23 + uVar18;
  uVar24 = uVar28 + uVar24;
  uVar11 = (uVar24 - 1) + uVar11;
  uVar22 = (uint)(uVar27 < uVar25);
  if (uVar27 == uVar25) {
    uVar22 = uVar32;
  }
  uVar32 = (((uint)(uVar20 < uVar26) + (uint)(uVar23 < uVar20) +
             uVar22 + (int)((ulonglong)lVar6 >> 0x20) + (uint)(uVar18 < uVar27) +
             (uint)(uVar28 < uVar23) + (uint)(uVar24 < uVar28)) - (uint)(uVar24 == 0)) +
           (uint)(uVar11 < uVar24 - 1);
  lVar6 = lVar4 + (ulonglong)uVar21 * (ulonglong)uVar16;
  uVar24 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar22 = (uint)((ulonglong)uVar21 * (ulonglong)uVar13);
  uVar20 = (uint)((ulonglong)uVar21 * (ulonglong)uVar13 >> 0x20);
  local_78 = local_78 + (uVar29 - uVar31);
  uVar29 = (uint)((ulonglong)uVar11 * (ulonglong)uVar13);
  uVar31 = (uint)((ulonglong)uVar11 * (ulonglong)uVar13 >> 0x20);
  lVar5 = lVar3 + (ulonglong)uVar21 * (ulonglong)uVar30;
  lVar9 = (ulonglong)uVar11 * (ulonglong)uVar16 + lVar5;
  uVar27 = (uint)lVar9;
  uVar26 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar25 = (uint)((ulonglong)lVar9 >> 0x20);
  uVar23 = uVar29 + (int)((ulonglong)uVar30 * (ulonglong)uVar32);
  bVar8 = uVar25 < uVar26;
  if (uVar25 == uVar26) {
    bVar8 = uVar27 < (uint)lVar5;
  }
  uVar29 = (uint)(uVar23 < uVar29);
  bVar7 = uVar26 < uVar10;
  if (uVar26 == uVar10) {
    bVar7 = (uint)lVar5 < (uint)lVar3;
  }
  uVar10 = uVar31 + (int)((ulonglong)uVar30 * (ulonglong)uVar32 >> 0x20) + uVar29;
  bVar1 = uVar24 < uVar19;
  if (uVar24 == uVar19) {
    bVar1 = (uint)lVar6 < (uint)lVar4;
  }
  uVar28 = uVar22 + (int)((ulonglong)uVar16 * (ulonglong)uVar32);
  uVar26 = (uint)bVar7 + (uint)bVar8;
  uVar18 = uVar10 + (int)((ulonglong)uVar32 * (ulonglong)uVar13);
  uVar24 = (uint)(uVar27 + uVar24 < uVar27);
  uVar19 = (uint)(uVar10 < uVar31);
  if (uVar10 == uVar31) {
    uVar19 = uVar29;
  }
  uVar31 = uVar23 + uVar26;
  uVar27 = uVar28 + (int)((ulonglong)uVar11 * (ulonglong)uVar30);
  uVar13 = uVar19 + (int)((ulonglong)uVar32 * (ulonglong)uVar13 >> 0x20);
  uVar33 = (uint)(uVar27 < uVar28);
  uVar22 = (uint)(uVar28 < uVar22);
  uVar28 = uVar25 + bVar1 + uVar24;
  uVar34 = uVar20 + (int)((ulonglong)uVar16 * (ulonglong)uVar32 >> 0x20) + uVar22;
  uVar32 = uVar18 + (uVar26 < bVar7) + (uint)(uVar31 < uVar23);
  uVar16 = uVar13 + (uVar18 < uVar10);
  uVar29 = (uint)(uVar32 < uVar18);
  if (uVar32 == uVar18) {
    uVar29 = (uint)(uVar31 < uVar23);
  }
  uVar10 = uVar34 + (int)((ulonglong)uVar11 * (ulonglong)uVar30 >> 0x20) + uVar33;
  uVar29 = uVar16 + uVar29;
  uVar11 = (uint)(uVar10 < uVar34);
  if (uVar10 == uVar34) {
    uVar11 = uVar33;
  }
  uVar23 = (uint)(uVar34 < uVar20);
  if (uVar34 == uVar20) {
    uVar23 = uVar22;
  }
  uVar20 = (uint)(uVar28 < uVar25);
  if (uVar28 == uVar25) {
    uVar20 = uVar24;
  }
  uVar10 = uVar31 + uVar10;
  uVar24 = uVar29 + (uVar23 + uVar11 < uVar23);
  uVar23 = uVar32 + uVar23 + uVar11 + (uint)(uVar10 < uVar31);
  uVar22 = uVar20 + (uVar28 + uVar27 < uVar28);
  uVar11 = (uint)(uVar23 < uVar32);
  if (uVar23 == uVar32) {
    uVar11 = (uint)(uVar10 < uVar31);
  }
  uVar31 = uVar10 + uVar22;
  uVar11 = uVar24 + uVar11;
  uVar20 = uVar23 + (uVar22 < uVar20) + (uint)(uVar31 < uVar10);
  uVar22 = (uint)(uVar20 < uVar23);
  if (uVar20 == uVar23) {
    uVar22 = (uint)(uVar31 < uVar10);
  }
  uVar22 = uVar11 + uVar22;
  if ((char)((uVar13 < uVar19) + (uVar16 < uVar13) + (uVar29 < uVar16) + (uVar24 < uVar29) +
             (uVar11 < uVar24) + (uVar22 < uVar11)) == '\0' && uVar22 == 0) {
    local_78 = local_78 + -1;
  }
  else {
    uVar31 = uVar31 >> 1 | uVar20 * -0x80000000;
    uVar20 = uVar20 >> 1 | uVar22 * -0x80000000;
  }
  if (local_78 < 0x4000) {
    iVar2 = (int)((ulonglong)uVar31 * (ulonglong)(uint)b._8_4_);
    uVar29 = -iVar2;
    uVar16 = -((int)((ulonglong)uVar31 * (ulonglong)(uint)b._8_4_ >> 0x20) + uVar31 * b._12_4_ +
               uVar20 * b._8_4_ + (uint)(iVar2 != 0));
    if (local_78 < -0x3ffe) {
      if (local_78 + 0x3fff == 0) {
        uVar11 = (uint)b._12_4_ >> 1 | uVar12 << 0x1f;
        bVar8 = uVar11 < uVar16;
        if (uVar11 == uVar16) {
          bVar8 = ((uint)b._8_4_ >> 1 | b._12_4_ << 0x1f) < uVar29;
        }
        if ((uVar12 >> 1 == 0 && bVar8) && (uVar31 == 0xffffffff && uVar20 == 0x7fffffff)) {
          local_58[9] = 0x80000000;
          b._8_4_ = 0;
          uVar17 = uVar17 | 1;
          goto LAB_000647c0;
        }
      }
      local_58[9] = 0;
      b._8_4_ = 0;
    }
    else {
                    /* Unresolved local var: u1 round@[???]
                       Unresolved local var: u80 absResult@[???] */
      uVar11 = (uint)b._12_4_ >> 1 | uVar12 << 0x1f;
      bVar8 = uVar11 < uVar16;
      if (uVar11 == uVar16) {
        bVar8 = ((uint)b._8_4_ >> 1 | b._12_4_ << 0x1f) < uVar29;
      }
      uVar29 = (uint)bVar8;
      if (uVar12 >> 1 != 0) {
        uVar29 = 0;
      }
      uVar12 = (uint)(uVar31 + uVar29 < uVar31);
      local_58[9] = uVar20 + uVar12;
      uVar14 = (ushort)(local_58[9] < uVar20);
      local_58[9] = local_58[9] | 0x80000000;
      if (uVar12 == 0) {
        uVar14 = 0;
      }
      b._8_4_ = uVar31 + uVar29;
      uVar17 = (short)(local_78 + 0x3fff) + uVar14 | uVar17;
    }
  }
  else {
    local_58[9] = 0x80000000;
    b._8_4_ = 0;
    uVar17 = uVar14 | 0x7fff;
  }
LAB_000647c0:
  *puVar15 = b._8_4_;
  *(ushort *)(puVar15 + 2) = uVar17;
  puVar15[1] = local_58[9];
  return;
}

