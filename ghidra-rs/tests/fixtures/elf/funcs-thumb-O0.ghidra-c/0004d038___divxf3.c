
void __divxf3(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  int iVar8;
  ushort uVar9;
  uint *puVar10;
  byte bVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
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
  int iVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  bool bVar34;
  bool bVar35;
  bool bVar36;
  bool bVar37;
  byte in_Q;
  ushort uStack00000010;
  uint local_94;
  int local_90;
  uint local_7c;
  uint local_70;
  uint local_6c;
  uint local_58 [13];
  
  uVar12 = (uint)b.mantissa;
  local_6c = a._12_4_;
  local_7c = a._8_4_;
  puVar10 = (uint *)a.mantissa;
                    /* Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u80 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 aSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u64 q63b@[???]
                       Unresolved local var: u64 recip64@[???]
                       Unresolved local var: u64 correction64@[???]
                       Unresolved local var: u128 reciprocal@[???]
                       Unresolved local var: u128 correction@[???]
                       Unresolved local var: u64 cLo@[???]
                       Unresolved local var: u128 quotient128@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u64 quotient@[???]
                       Unresolved local var: u64 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar9 = uStack00000010 ^ (ushort)b.mantissa;
  uVar12 = uVar12 & 0x7fff;
  uVar15 = _uStack00000010 & 0x7fff;
  uVar17 = uVar9 & 0x8000;
  uVar21 = uVar12 - 0x7fff & 0xffff;
  local_70 = 0;
  bVar34 = 0x8001 < uVar21;
  if (bVar34) {
    uVar21 = uVar15 - 0x7fff & 0xffff;
  }
  if (!bVar34 || uVar21 < 0x8002) {
    if (0x7ffe < uVar12 &&
        (uint)(local_6c < 0x80000000 || 0x80000000 - local_6c < (uint)(local_7c == 0)) <=
        0x7fff - uVar12) {
      local_6c = local_6c | 0x40000000;
      uVar17 = (ushort)b.mantissa;
      goto LAB_0004d768;
    }
    if (0x7ffe < uVar15 &&
        (uint)((uint)b._12_4_ < 0x80000000 || 0x80000000 - b._12_4_ < (uint)(b._8_4_ == 0)) <=
        0x7fff - uVar15) {
      local_6c = b._12_4_ | 0x40000000;
      local_7c = b._8_4_;
      uVar17 = uStack00000010;
      goto LAB_0004d768;
    }
    if ((local_7c == 0 && uVar12 == 0x7fff) && local_6c == 0x80000000) {
      local_7c = 0;
      local_6c = 0x80000000;
      if ((b._8_4_ == 0 && uVar15 == 0x7fff) && b._12_4_ == -0x80000000) {
        local_6c = 0xc0000000;
        uVar17 = 0x7fff;
      }
      else {
        uVar17 = uVar9 | 0x7fff;
      }
      goto LAB_0004d768;
    }
    if ((b._8_4_ != 0 || uVar15 != 0x7fff) || b._12_4_ != -0x80000000) {
      if ((local_7c != 0 || uVar12 != 0) || local_6c != 0) {
        if ((b._8_4_ == 0 && uVar15 == 0) && b._12_4_ == 0) {
          uVar17 = uVar9 | 0x7fff;
          local_6c = 0x80000000;
          local_7c = 0;
          goto LAB_0004d768;
        }
        if (uVar12 == 0 && (0x7fffffff < local_6c) <= uVar12) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
          local_58[0xb] = 0;
          local_58[10] = 0;
          local_58[7] = 0;
          local_58[8] = local_7c;
          local_58[9] = local_6c;
          local_58[6] = 0;
          local_58[5] = 0;
          local_58[4] = 0;
          uVar21 = LZCOUNT(local_7c) + 0x20;
          if (local_6c != 0) {
            uVar21 = LZCOUNT(local_6c);
          }
          uVar20 = uVar21 & 0x1f;
          local_90 = 1 - uVar21;
          iVar13 = -(uVar21 >> 3 & 0xc);
          uVar21 = *(uint *)((int)local_58 + iVar13 + 0x20);
          uVar14 = *(uint *)((int)local_58 + iVar13 + 0x24);
          local_7c = uVar21 << uVar20;
          local_6c = uVar14 << uVar20 | (uVar21 >> 1) >> (uVar20 ^ 0x1f);
          local_94 = (*(int *)((int)local_58 + iVar13 + 0x28) << uVar20 |
                     (uVar14 >> 1) >> (uVar20 ^ 0x1f)) & 0xffff;
        }
        else {
          local_94 = 0;
          local_90 = 0;
        }
        if (uVar15 == 0 && (0x7fffffff < (uint)b._12_4_) <= uVar15) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
          local_58[3] = 0;
          local_58[2] = 0;
          uVar21 = LZCOUNT(b._8_4_) + 0x20;
          local_58[0] = b._8_4_;
          if (b._12_4_ != 0) {
            uVar21 = LZCOUNT(b._12_4_);
          }
          local_58[1] = b._12_4_;
          uVar14 = uVar21 & 0x1f;
          iVar13 = -(uVar21 >> 3 & 0xc);
          local_90 = uVar21 + local_90 + -1;
          uVar21 = *(uint *)((int)local_58 + iVar13 + 4);
          b._8_4_ = *(uint *)((int)local_58 + iVar13) << uVar14;
          b._12_4_ = uVar21 << uVar14 | (*(uint *)((int)local_58 + iVar13) >> 1) >> (uVar14 ^ 0x1f);
          local_70 = (*(int *)((int)local_58 + iVar13 + 8) << uVar14 |
                     (uVar21 >> 1) >> (uVar14 ^ 0x1f)) & 0xffff;
        }
        else {
          local_70 = 0;
        }
        goto LAB_0004d0ec;
      }
      if ((b._8_4_ == 0 && uVar15 == 0) && b._12_4_ == 0) {
        local_6c = 0xc0000000;
        local_7c = 0;
        uVar17 = 0x7fff;
        goto LAB_0004d768;
      }
    }
    local_7c = 0;
    local_6c = 0;
    goto LAB_0004d768;
  }
  local_90 = 0;
  local_94 = 0;
LAB_0004d0ec:
  uVar22 = 0xf9de6484 - b._8_4_;
  uVar20 = 0x7504f333 - (b._12_4_ + (uint)(0xf9de6484 < (uint)b._8_4_));
  uVar21 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)b._8_4_ >> 0x20);
  lVar1 = (ulonglong)uVar22 * (ulonglong)(uint)b._12_4_ +
          ((ulonglong)uVar22 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar14 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar34 = CARRY4((uint)((ulonglong)uVar20 * (ulonglong)(uint)b._8_4_),(uint)lVar1);
  lVar1 = (ulonglong)uVar20 * (ulonglong)(uint)b._12_4_ +
          (ulonglong)
          CONCAT14(CARRY4(uVar14,uVar21) || CARRY4(uVar14 + uVar21,(uint)bVar34),
                   uVar14 + uVar21 + (uint)bVar34) +
          CONCAT44(uVar20 * local_70 + (int)((ulonglong)local_70 * (ulonglong)uVar22 >> 0x20),
                   (int)((ulonglong)local_70 * (ulonglong)uVar22));
  iVar13 = (int)lVar1;
  uVar21 = -iVar13;
  uVar14 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar13 != 0));
  lVar2 = (ulonglong)uVar20 * (ulonglong)uVar21;
  uVar28 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar1 = (ulonglong)uVar22 * (ulonglong)uVar14 + ((ulonglong)uVar22 * (ulonglong)uVar21 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar5 = ((ulonglong)uVar20 * (ulonglong)uVar14 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar28) ||
                   CARRY4(uVar21 + uVar28,(uint)CARRY4((uint)lVar2,(uint)lVar1)),
                   (int)((ulonglong)(lVar2 + lVar1) >> 0x20))) * 2;
  uVar20 = (uint)(lVar2 + lVar1) >> 0x1f | (uint)lVar5;
  uVar22 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar14 = (uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20 >> 0x20);
  lVar1 = (ulonglong)(uint)b._8_4_ * (ulonglong)uVar22 +
          ((ulonglong)(uint)b._8_4_ * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar34 = CARRY4((uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20),(uint)lVar1);
  lVar1 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar14) || CARRY4(uVar21 + uVar14,(uint)bVar34),
                   uVar21 + uVar14 + (uint)bVar34) +
          CONCAT44(local_70 * uVar22 + (int)((ulonglong)uVar20 * (ulonglong)local_70 >> 0x20),
                   (int)((ulonglong)uVar20 * (ulonglong)local_70));
  iVar13 = (int)lVar1;
  uVar21 = -iVar13;
  uVar14 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar13 != 0));
  lVar2 = (ulonglong)uVar14 * (ulonglong)uVar20;
  uVar28 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar1 = (ulonglong)uVar21 * (ulonglong)uVar22 + ((ulonglong)uVar21 * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar28) ||
                   CARRY4(uVar21 + uVar28,(uint)CARRY4((uint)lVar2,(uint)lVar1)),
                   (int)((ulonglong)(lVar2 + lVar1) >> 0x20))) * 2;
  uVar20 = (uint)(lVar2 + lVar1) >> 0x1f | (uint)lVar5;
  uVar22 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar14 = (uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20 >> 0x20);
  lVar1 = (ulonglong)(uint)b._8_4_ * (ulonglong)uVar22 +
          ((ulonglong)(uint)b._8_4_ * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar34 = CARRY4((uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20),(uint)lVar1);
  lVar1 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar14) || CARRY4(uVar21 + uVar14,(uint)bVar34),
                   uVar21 + uVar14 + (uint)bVar34) +
          CONCAT44(local_70 * uVar22 + (int)((ulonglong)uVar20 * (ulonglong)local_70 >> 0x20),
                   (int)((ulonglong)uVar20 * (ulonglong)local_70));
  iVar13 = (int)lVar1;
  uVar21 = -iVar13;
  uVar14 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar13 != 0));
  lVar2 = (ulonglong)uVar14 * (ulonglong)uVar20;
  uVar28 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar1 = (ulonglong)uVar21 * (ulonglong)uVar22 + ((ulonglong)uVar21 * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar28) ||
                   CARRY4(uVar21 + uVar28,(uint)CARRY4((uint)lVar2,(uint)lVar1)),
                   (int)((ulonglong)(lVar2 + lVar1) >> 0x20))) * 2;
  uVar20 = (uint)(lVar2 + lVar1) >> 0x1f | (uint)lVar5;
  uVar22 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar14 = (uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20 >> 0x20);
  lVar1 = (ulonglong)(uint)b._8_4_ * (ulonglong)uVar22 +
          ((ulonglong)(uint)b._8_4_ * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar34 = CARRY4((uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20),(uint)lVar1);
  lVar1 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar14) || CARRY4(uVar21 + uVar14,(uint)bVar34),
                   uVar21 + uVar14 + (uint)bVar34) +
          CONCAT44(local_70 * uVar22 + (int)((ulonglong)uVar20 * (ulonglong)local_70 >> 0x20),
                   (int)((ulonglong)uVar20 * (ulonglong)local_70));
  iVar13 = (int)lVar1;
  uVar21 = -iVar13;
  uVar14 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar13 != 0));
  lVar2 = (ulonglong)uVar14 * (ulonglong)uVar20;
  uVar28 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar1 = (ulonglong)uVar21 * (ulonglong)uVar22 + ((ulonglong)uVar21 * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar28) ||
                   CARRY4(uVar21 + uVar28,(uint)CARRY4((uint)lVar2,(uint)lVar1)),
                   (int)((ulonglong)(lVar2 + lVar1) >> 0x20))) * 2;
  uVar20 = (uint)(lVar2 + lVar1) >> 0x1f | (uint)lVar5;
  uVar22 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar14 = (uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20 >> 0x20);
  lVar1 = (ulonglong)(uint)b._8_4_ * (ulonglong)uVar22 +
          ((ulonglong)(uint)b._8_4_ * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar34 = CARRY4((uint)((ulonglong)(uint)b._12_4_ * (ulonglong)uVar20),(uint)lVar1);
  lVar1 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar14) || CARRY4(uVar21 + uVar14,(uint)bVar34),
                   uVar21 + uVar14 + (uint)bVar34) +
          CONCAT44(local_70 * uVar22 + (int)((ulonglong)uVar20 * (ulonglong)local_70 >> 0x20),
                   (int)((ulonglong)uVar20 * (ulonglong)local_70));
  iVar13 = (int)lVar1;
  uVar21 = -iVar13;
  uVar14 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar13 != 0));
  lVar2 = (ulonglong)uVar14 * (ulonglong)uVar20;
  uVar28 = (uint)((ulonglong)lVar2 >> 0x20);
  lVar1 = (ulonglong)uVar21 * (ulonglong)uVar22 + ((ulonglong)uVar21 * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar5 = ((ulonglong)uVar14 * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar28) ||
                   CARRY4(uVar21 + uVar28,(uint)CARRY4((uint)lVar2,(uint)lVar1)),
                   (int)((ulonglong)(lVar2 + lVar1) >> 0x20))) * 2;
  uVar21 = (uint)(lVar2 + lVar1) >> 0x1f | (uint)lVar5;
  uVar24 = uVar21 - 1;
  uVar19 = (int)((ulonglong)lVar5 >> 0x20) - (uint)(uVar21 == 0);
                    /* Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 r1@[???] */
  uVar3 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar24;
  uVar14 = (uint)(uVar3 >> 0x20);
  uVar21 = (uint)((ulonglong)(uint)b._8_4_ * (ulonglong)uVar19 >> 0x20);
  lVar1 = (ulonglong)(uint)b._8_4_ * (ulonglong)uVar19 +
          ((ulonglong)uVar14 << 0x20 | uVar3 & 0xffffffff);
  uVar22 = (uint)lVar1;
  iVar27 = (int)((ulonglong)(uint)b._8_4_ * (ulonglong)uVar24);
  uVar28 = (uint)((ulonglong)(uint)b._8_4_ * (ulonglong)uVar24 >> 0x20);
  lVar1 = (ulonglong)(uint)b._12_4_ * (ulonglong)uVar19 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar14) ||
                   CARRY4(uVar21 + uVar14,
                          (uint)CARRY4((uint)((ulonglong)(uint)b._8_4_ * (ulonglong)uVar19),
                                       (uint)uVar3)),(int)((ulonglong)lVar1 >> 0x20));
  uVar16 = (uint)lVar1;
  iVar13 = uVar16 + CARRY4(uVar22,uVar28);
  uVar20 = -iVar27;
  bVar34 = -(uVar22 + uVar28) < (uint)(iVar27 == 0);
  uVar21 = -(uVar22 + uVar28 + (uint)(iVar27 != 0));
  uVar14 = -(iVar13 + (uint)!bVar34);
  uVar22 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)CARRY4(uVar16,(uint)CARRY4(uVar22,uVar28)) +
            (uint)((uint)bVar34 <= (uint)-iVar13));
                    /* Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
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
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  uVar3 = (ulonglong)uVar24 * (ulonglong)uVar14;
  uVar32 = (uint)(uVar3 >> 0x20);
  uVar4 = (ulonglong)uVar24 * (ulonglong)uVar22;
  uVar28 = (uint)(uVar4 >> 0x20);
  lVar1 = (ulonglong)uVar19 * (ulonglong)uVar14 + ((ulonglong)uVar28 << 0x20 | uVar4 & 0xffffffff);
  uVar29 = (uint)lVar1;
  uVar16 = (uint)((ulonglong)uVar19 * (ulonglong)uVar14 >> 0x20);
  lVar6 = (ulonglong)uVar19 * (ulonglong)uVar22 +
          (ulonglong)
          CONCAT14(CARRY4(uVar16,uVar28) ||
                   CARRY4(uVar16 + uVar28,
                          (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar14),(uint)uVar4)),
                   (int)((ulonglong)lVar1 >> 0x20));
  uVar28 = (uint)lVar6;
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product44@[???] */
  lVar1 = (ulonglong)uVar19 * (ulonglong)uVar21 + ((ulonglong)uVar32 << 0x20 | uVar3 & 0xffffffff);
  uVar26 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar14 = (uint)((ulonglong)uVar19 * (ulonglong)uVar21 >> 0x20);
  uVar4 = (ulonglong)uVar24 * (ulonglong)uVar21;
  uVar16 = (uint)(uVar4 >> 0x20);
  lVar2 = (ulonglong)uVar19 * (ulonglong)uVar20 + ((ulonglong)uVar16 << 0x20 | uVar4 & 0xffffffff);
  uVar22 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar18 = (uint)((ulonglong)uVar19 * (ulonglong)uVar20 >> 0x20);
  uVar21 = (uint)(CARRY4(uVar14,uVar32) ||
                 CARRY4(uVar14 + uVar32,
                        (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar21),(uint)uVar3)));
  bVar34 = CARRY4(uVar18,uVar16) ||
           CARRY4(uVar18 + uVar16,
                  (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar20),(uint)uVar4));
  uVar14 = (uint)bVar34;
  lVar5 = lVar1 + (ulonglong)CONCAT14(bVar34,uVar22);
  uVar16 = (uint)lVar5;
  bVar35 = CARRY4(uVar26,uVar14) || CARRY4(uVar26 + uVar14,(uint)CARRY4((uint)lVar1,uVar22));
  uVar14 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar18 = uVar21 + bVar35;
  uVar22 = uVar14 + uVar29;
  uVar19 = uVar28 + uVar18 + (uint)CARRY4(uVar14,uVar29);
  bVar36 = CARRY4((uint)lVar2,(uint)((ulonglong)uVar24 * (ulonglong)uVar20 >> 0x20));
  bVar34 = CARRY4(uVar16,(uint)bVar36);
  uVar16 = uVar16 + bVar36;
  bVar36 = CARRY4(uVar22,(uint)bVar34);
  uVar22 = uVar22 + bVar34;
  uVar20 = uVar19 + bVar36;
  uVar25 = uVar16 - 2;
  bVar34 = uVar22 < (1 < uVar16);
  uVar32 = uVar22 - (1 >= uVar16);
  uVar30 = uVar20 - (uVar22 == 0 && !bVar34);
  uVar19 = ((uint)CARRY4(uVar21,(uint)bVar35) + (uint)CARRY4(uVar18,(uint)CARRY4(uVar14,uVar29)) +
            (int)((ulonglong)lVar6 >> 0x20) +
            (uint)(CARRY4(uVar28,uVar18) || CARRY4(uVar28 + uVar18,(uint)CARRY4(uVar14,uVar29))) +
           (uint)CARRY4(uVar19,(uint)bVar36)) -
           (uint)(uVar20 == 0 && (uVar22 != 0 || bVar34) <= uVar20);
  uVar21 = local_7c << 2;
                    /* Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum6@[???] */
  uVar33 = local_6c << 2 | local_7c >> 0x1e;
  uVar3 = (ulonglong)uVar19 * (ulonglong)uVar33;
  uVar20 = (uint)(uVar3 >> 0x20);
  uVar24 = (local_94 & 0x3fff) << 2 | local_6c >> 0x1e;
  uVar14 = (uint)((ulonglong)uVar24 * (ulonglong)uVar30 >> 0x20);
  lVar1 = (ulonglong)uVar24 * (ulonglong)uVar30 + ((ulonglong)uVar20 << 0x20 | uVar3 & 0xffffffff);
  uVar16 = (uint)lVar1;
  uVar23 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar34 = CARRY4(uVar14,uVar20) ||
           CARRY4(uVar14 + uVar20,
                  (uint)CARRY4((uint)((ulonglong)uVar24 * (ulonglong)uVar30),(uint)uVar3));
  uVar20 = (uint)((ulonglong)uVar24 * (ulonglong)uVar25 >> 0x20);
  uVar14 = (uint)bVar34;
  uVar3 = (ulonglong)uVar33 * (ulonglong)uVar32;
  uVar22 = (uint)(uVar3 >> 0x20);
  lVar1 = (ulonglong)uVar24 * (ulonglong)uVar25 + ((ulonglong)uVar22 << 0x20 | uVar3 & 0xffffffff);
  uVar28 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar20 = (uint)(CARRY4(uVar20,uVar22) ||
                 CARRY4(uVar20 + uVar22,
                        (uint)CARRY4((uint)((ulonglong)uVar24 * (ulonglong)uVar25),(uint)uVar3)));
  lVar5 = (ulonglong)uVar21 * (ulonglong)uVar30;
  uVar22 = (uint)((ulonglong)lVar5 >> 0x20);
  bVar36 = CARRY4(uVar28,uVar22) || CARRY4(uVar28 + uVar22,(uint)CARRY4((uint)lVar1,(uint)lVar5));
  uVar28 = (uint)((ulonglong)(lVar1 + lVar5) >> 0x20);
  lVar6 = (ulonglong)uVar24 * (ulonglong)uVar19;
  uVar26 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar22 = (uint)CARRY4(uVar20,(uint)bVar36);
  lVar2 = lVar6 + (ulonglong)CONCAT14(bVar34,uVar23);
  uVar18 = (uint)lVar2;
  uVar29 = (uint)((ulonglong)lVar2 >> 0x20);
  bVar34 = (((byte)(bVar36 << 2 | in_Q) & 0x1f) >> 2 & 1) != 0;
  bVar36 = CARRY4(uVar16,uVar20) || CARRY4(uVar16 + uVar20,(uint)bVar34);
  uVar16 = uVar16 + uVar20 + (uint)bVar34;
  bVar34 = CARRY4(uVar18,uVar22) || CARRY4(uVar18 + uVar22,(uint)bVar36);
  uVar22 = uVar18 + uVar22 + (uint)bVar36;
  uVar18 = uVar29 + bVar34;
  uVar3 = (ulonglong)uVar19 * (ulonglong)uVar21;
  uVar20 = (uint)(uVar3 >> 0x20);
  lVar7 = (ulonglong)uVar33 * (ulonglong)uVar30;
  uVar31 = (uint)((ulonglong)lVar7 >> 0x20);
  lVar2 = (ulonglong)uVar24 * (ulonglong)uVar32 + ((ulonglong)uVar20 << 0x20 | uVar3 & 0xffffffff);
  uVar19 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar30 = (uint)((ulonglong)uVar24 * (ulonglong)uVar32 >> 0x20);
  uVar20 = (uint)(CARRY4(uVar30,uVar20) ||
                 CARRY4(uVar30 + uVar20,
                        (uint)CARRY4((uint)((ulonglong)uVar24 * (ulonglong)uVar32),(uint)uVar3)));
  uVar24 = (uint)(lVar7 + lVar2);
  bVar36 = CARRY4(uVar19,uVar31) || CARRY4(uVar19 + uVar31,(uint)CARRY4((uint)lVar2,(uint)lVar7));
  uVar30 = (uint)((ulonglong)(lVar7 + lVar2) >> 0x20);
  uVar19 = uVar20 + bVar36;
  uVar20 = (uint)CARRY4(uVar20,(uint)bVar36);
  uVar31 = uVar16 + uVar30;
  bVar36 = CARRY4(uVar22,uVar19) || CARRY4(uVar22 + uVar19,(uint)CARRY4(uVar16,uVar30));
  uVar30 = uVar22 + uVar19 + (uint)CARRY4(uVar16,uVar30);
  uVar19 = uVar18 + uVar20 + (uint)bVar36;
  uVar3 = (ulonglong)uVar21 * (ulonglong)uVar32;
  uVar22 = (uint)(uVar3 >> 0x20);
  uVar21 = (uint)((ulonglong)uVar33 * (ulonglong)uVar25 >> 0x20);
  uVar21 = (uint)(CARRY4(uVar21,uVar22) ||
                 CARRY4(uVar21 + uVar22,
                        (uint)CARRY4((uint)((ulonglong)uVar33 * (ulonglong)uVar25),(uint)uVar3)));
  bVar35 = CARRY4((uint)(lVar1 + lVar5),
                  (uint)((ulonglong)uVar33 * (ulonglong)uVar25 +
                         ((ulonglong)uVar22 << 0x20 | uVar3 & 0xffffffff) >> 0x20));
  uVar16 = uVar28 + uVar21 + (uint)bVar35;
  uVar21 = (uint)(CARRY4(uVar28,uVar21) || CARRY4(uVar28 + uVar21,(uint)bVar35));
  uVar22 = (uint)CARRY4(uVar21,(uint)CARRY4(uVar16,uVar24));
  bVar35 = CARRY4(uVar31,uVar21) || CARRY4(uVar31 + uVar21,(uint)CARRY4(uVar16,uVar24));
  uVar21 = uVar31 + uVar21 + (uint)CARRY4(uVar16,uVar24);
  bVar37 = CARRY4(uVar30,uVar22) || CARRY4(uVar30 + uVar22,(uint)bVar35);
  uVar22 = uVar30 + uVar22 + (uint)bVar35;
  iVar13 = uVar19 + bVar37;
  bVar11 = (CARRY4(uVar14,uVar26) || CARRY4(uVar14 + uVar26,(uint)CARRY4(uVar23,(uint)lVar6))) +
           CARRY4(uVar29,(uint)bVar34) +
           (CARRY4(uVar18,uVar20) || CARRY4(uVar18 + uVar20,(uint)bVar36)) +
           CARRY4(uVar19,(uint)bVar37);
  local_90 = local_90 + (uVar12 - uVar15);
  if (bVar11 == 0 && (iVar13 != 0) <= bVar11) {
    local_90 = local_90 + -1;
  }
  else {
    bVar11 = (byte)uVar22;
    uVar22 = uVar22 >> 1 | iVar13 * -0x80000000;
    uVar21 = (uint)(bVar11 & 1) << 0x1f | uVar21 >> 1;
  }
  iVar13 = (int)((ulonglong)(uint)b._8_4_ * (ulonglong)uVar21);
  uVar12 = -iVar13;
  iVar13 = uVar22 * b._8_4_ +
           uVar21 * b._12_4_ + (int)((ulonglong)(uint)b._8_4_ * (ulonglong)uVar21 >> 0x20) +
           (uint)(iVar13 != 0);
  if (local_90 < 0x4000) {
    iVar27 = local_90 + 0x3fff;
    if (-0x3fff < local_90) {
                    /* Unresolved local var: u80 absResult@[???] */
      uVar15 = (uint)b._12_4_ >> 1 | local_70 << 0x1f;
      local_7c = uVar21 + 1;
      local_6c = uVar22 + (0xfffffffe < uVar21);
      iVar8 = iVar27 + (uint)CARRY4(uVar22,(uint)(0xfffffffe < uVar21));
      if (local_70 >> 1 != 0 ||
          local_70 >> 1 <
          (uint)((uint)-iVar13 < uVar15 ||
                uVar15 + iVar13 <
                (uint)(uVar12 <= ((uint)((byte)b._12_4_ & 1) << 0x1f | (uint)b._8_4_ >> 1)))) {
        local_7c = uVar21;
        local_6c = uVar22;
        iVar8 = iVar27;
      }
      local_6c = local_6c | 0x80000000;
      uVar17 = (ushort)iVar8 | uVar17;
      goto LAB_0004d768;
    }
    if (((iVar27 != 0) ||
        (uVar15 = (uint)b._12_4_ >> 1 | local_70 << 0x1f,
        local_70 >> 1 != 0 ||
        local_70 >> 1 <
        (uint)((uint)-iVar13 < uVar15 ||
              uVar15 + iVar13 <
              (uint)(uVar12 <= ((uint)((byte)b._12_4_ & 1) << 0x1f | (uint)b._8_4_ >> 1))))) ||
       (uVar21 != 0xffffffff || uVar22 != 0x7fffffff)) {
      local_7c = 0;
      local_6c = 0;
      goto LAB_0004d768;
    }
    uVar17 = uVar17 | 1;
  }
  else {
    uVar17 = uVar9 | 0x7fff;
  }
  local_6c = 0x80000000;
  local_7c = 0;
LAB_0004d768:
  *puVar10 = local_7c;
  *(ushort *)(puVar10 + 2) = uVar17;
  puVar10[1] = local_6c;
  return;
}

