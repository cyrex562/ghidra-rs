
void __divtf3(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  longlong lVar7;
  byte bVar8;
  uint *puVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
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
  int iVar31;
  uint uVar32;
  uint uVar33;
  uint uVar34;
  uint uVar35;
  uint uVar36;
  uint uVar37;
  uint uVar38;
  uint uVar39;
  uint uVar40;
  uint uVar41;
  bool bVar42;
  bool bVar43;
  bool bVar44;
  bool bVar45;
  bool bVar46;
  byte in_Q;
  uint in_stack_00000010;
  uint in_stack_00000014;
  int local_b8;
  uint local_a8;
  uint local_9c;
  uint local_98;
  uint local_90;
  uint local_8c;
  uint local_88 [4];
  undefined4 local_78;
  undefined4 local_74;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  uint local_58 [13];
  
  local_a8 = a.hi._4_4_;
  local_90 = (uint)a.hi;
  puVar9 = (uint *)a.lo;
                    /* Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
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
                       Unresolved local var: u128 quotient@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: u128 residual@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar12 = 0x7fff;
  uVar30 = (in_stack_00000014 & 0x7fffffff) >> 0x10;
  uVar34 = (in_stack_00000014 ^ b.lo._4_4_) & 0x80000000;
  uVar21 = (b.lo._4_4_ & 0x7fffffff) >> 0x10;
  local_58[3] = in_stack_00000014 & 0xffff;
  local_9c = b.lo._4_4_ & 0xffff;
  local_98 = (uint)b.lo;
  bVar43 = 0xffff8001 < uVar21 - 0x7fff;
  if (bVar43) {
    uVar12 = uVar30 - 0x7fff;
  }
  if (!bVar43 || uVar12 < 0xffff8002) {
    uVar12 = b.lo._4_4_ & 0x7fffffff;
    if (0x7ffeffff < uVar12 &&
        (uint)(-(uint)b.lo < (uint)(-local_a8 < (uint)(local_90 == 0))) <= 0x7fff0000 - uVar12) {
      uVar34 = b.lo._4_4_ | 0x8000;
      b.hi._0_4_ = local_90;
      b.hi._4_4_ = local_a8;
      goto LAB_0004d000;
    }
    uVar20 = in_stack_00000014 & 0x7fffffff;
    if (0x7ffeffff < uVar20 &&
        (uint)(-in_stack_00000010 < (uint)(-b.hi._4_4_ < (uint)((uint)b.hi == 0))) <=
        0x7fff0000 - uVar20) {
      uVar34 = in_stack_00000014 | 0x8000;
      b.lo._0_4_ = in_stack_00000010;
      goto LAB_0004d000;
    }
    if ((local_90 == 0 && (uint)b.lo == 0) && (local_a8 == 0 && uVar12 == 0x7fff0000)) {
      if (((uint)b.hi == 0 && in_stack_00000010 == 0) && (b.hi._4_4_ == 0 && uVar20 == 0x7fff0000))
      {
LAB_0004cc1c:
        uVar34 = 0x7fff8000;
      }
      else {
LAB_0004ce80:
        uVar34 = uVar34 | 0x7fff0000;
      }
    }
    else if (((uint)b.hi != 0 || in_stack_00000010 != 0) ||
             (b.hi._4_4_ != 0 || uVar20 != 0x7fff0000)) {
      if ((local_90 != 0 || (uint)b.lo != 0) || (local_a8 != 0 || uVar12 != 0)) {
        if (((uint)b.hi != 0 || in_stack_00000010 != 0) || (b.hi._4_4_ != 0 || uVar20 != 0)) {
          local_b8 = 0;
          if (uVar12 < 0x10000) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
            local_58[8] = local_90;
            local_58[7] = 0;
            local_58[6] = 0;
            iVar14 = LZCOUNT(local_90) + 0x20;
            local_58[5] = 0;
            local_58[4] = 0;
            iVar11 = LZCOUNT((uint)b.lo) + 0x20;
            local_58[9] = local_a8;
            local_58[10] = (uint)b.lo;
            local_58[0xb] = local_9c;
            if (local_9c != 0) {
              iVar11 = LZCOUNT(local_9c);
            }
            if (local_a8 != 0) {
              iVar14 = LZCOUNT(local_a8);
            }
            if ((uint)b.lo == 0 && local_9c == 0) {
              iVar11 = iVar14 + 0x40;
            }
            uVar12 = iVar11 - 0xf;
            uVar24 = uVar12 & 0x1f;
            uVar37 = uVar24 ^ 0x1f;
            iVar11 = -(uVar12 >> 3 & 0xc);
            local_90 = *(uint *)((int)local_88 + iVar11 + 0x50);
            local_b8 = 1 - (uVar12 & 0xff);
            uVar17 = *(uint *)((int)local_88 + iVar11 + 0x54);
            uVar12 = *(uint *)((int)local_88 + iVar11 + 0x58);
            local_a8 = uVar17 << uVar24 | (local_90 >> 1) >> uVar37;
            local_9c = *(int *)((int)local_88 + iVar11 + 0x5c) << uVar24 | (uVar12 >> 1) >> uVar37;
            b.lo._0_4_ = uVar12 << uVar24 | (uVar17 >> 1) >> uVar37;
            local_90 = local_90 << uVar24;
          }
          local_98 = (uint)b.lo;
          if (0xffff < uVar20) goto LAB_0004c39c;
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
          local_5c = 0;
          local_60 = 0;
          iVar14 = LZCOUNT((uint)b.hi) + 0x20;
          local_64 = 0;
          local_68 = 0;
          iVar11 = LZCOUNT(in_stack_00000010) + 0x20;
          local_58[0] = (uint)b.hi;
          if (local_58[3] != 0) {
            iVar11 = LZCOUNT(local_58[3]);
          }
          if (b.hi._4_4_ != 0) {
            iVar14 = LZCOUNT(b.hi._4_4_);
          }
          if (in_stack_00000010 == 0 && local_58[3] == 0) {
            iVar11 = iVar14 + 0x40;
          }
          uVar12 = iVar11 - 0xf;
          local_58[1] = b.hi._4_4_;
          uVar24 = uVar12 & 0x1f;
          iVar11 = -(uVar12 >> 3 & 0xc);
          uVar20 = *(uint *)((int)local_88 + iVar11 + 0x30);
          uVar38 = uVar24 ^ 0x1f;
          uVar17 = *(uint *)((int)local_88 + iVar11 + 0x34);
          uVar37 = *(uint *)((int)local_88 + iVar11 + 0x38);
          local_8c = uVar20 << uVar24;
          b.hi._4_4_ = uVar17 << uVar24 | (uVar20 >> 1) >> uVar38;
          local_58[3] = *(int *)((int)local_88 + iVar11 + 0x3c) << uVar24 | (uVar37 >> 1) >> uVar38;
          in_stack_00000010 = uVar37 << uVar24 | (uVar17 >> 1) >> uVar38;
          local_b8 = local_b8 + (uVar12 & 0xff) + -1;
          goto LAB_0004c3a0;
        }
        goto LAB_0004ce80;
      }
      if (((uint)b.hi == 0 && in_stack_00000010 == 0) && (b.hi._4_4_ == 0 && uVar20 == 0))
      goto LAB_0004cc1c;
    }
    b.hi._0_4_ = 0;
    b.hi._4_4_ = 0;
    b.lo._0_4_ = 0;
    goto LAB_0004d000;
  }
  local_b8 = 0;
LAB_0004c39c:
  local_8c = (uint)b.hi;
LAB_0004c3a0:
  uVar22 = b.hi._4_4_ >> 0x11 | in_stack_00000010 << 0xf;
  uVar17 = 0xf9de6484 - uVar22;
  local_58[3] = local_58[3] | 0x10000;
  uVar27 = local_58[3] << 0xf | in_stack_00000010 >> 0x11;
  uVar37 = 0x7504f333 - (uVar27 + (0xf9de6484 < uVar22));
  lVar1 = (ulonglong)uVar17 * (ulonglong)uVar27 + ((ulonglong)uVar17 * (ulonglong)uVar22 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar37 * (ulonglong)uVar22 >> 0x20);
  bVar43 = CARRY4((uint)((ulonglong)uVar37 * (ulonglong)uVar22),(uint)lVar1);
  lVar1 = (ulonglong)uVar37 * (ulonglong)uVar27 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar20) || CARRY4(uVar12 + uVar20,(uint)bVar43),
                   uVar12 + uVar20 + (uint)bVar43);
  iVar11 = (int)lVar1;
  uVar12 = -iVar11;
  uVar20 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar11 != 0));
  lVar3 = (ulonglong)uVar37 * (ulonglong)uVar12;
  uVar24 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar1 = (ulonglong)uVar17 * (ulonglong)uVar20 + ((ulonglong)uVar17 * (ulonglong)uVar12 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar2 = ((ulonglong)uVar37 * (ulonglong)uVar20 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar24) ||
                   CARRY4(uVar12 + uVar24,(uint)CARRY4((uint)lVar3,(uint)lVar1)),
                   (int)((ulonglong)(lVar3 + lVar1) >> 0x20))) * 2;
  uVar17 = (uint)(lVar3 + lVar1) >> 0x1f | (uint)lVar2;
  uVar24 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar27 * (ulonglong)uVar17 >> 0x20);
  lVar1 = (ulonglong)uVar22 * (ulonglong)uVar24 + ((ulonglong)uVar22 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar43 = CARRY4((uint)((ulonglong)uVar27 * (ulonglong)uVar17),(uint)lVar1);
  lVar1 = (ulonglong)uVar27 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar20) || CARRY4(uVar12 + uVar20,(uint)bVar43),
                   uVar12 + uVar20 + (uint)bVar43);
  iVar11 = (int)lVar1;
  uVar12 = -iVar11;
  uVar20 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar11 != 0));
  lVar3 = (ulonglong)uVar20 * (ulonglong)uVar17;
  uVar37 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar24 + ((ulonglong)uVar12 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar2 = ((ulonglong)uVar20 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar37) ||
                   CARRY4(uVar12 + uVar37,(uint)CARRY4((uint)lVar3,(uint)lVar1)),
                   (int)((ulonglong)(lVar3 + lVar1) >> 0x20))) * 2;
  uVar17 = (uint)(lVar3 + lVar1) >> 0x1f | (uint)lVar2;
  uVar24 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar27 * (ulonglong)uVar17 >> 0x20);
  lVar1 = (ulonglong)uVar22 * (ulonglong)uVar24 + ((ulonglong)uVar22 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar43 = CARRY4((uint)((ulonglong)uVar27 * (ulonglong)uVar17),(uint)lVar1);
  lVar1 = (ulonglong)uVar27 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar20) || CARRY4(uVar12 + uVar20,(uint)bVar43),
                   uVar12 + uVar20 + (uint)bVar43);
  iVar11 = (int)lVar1;
  uVar12 = -iVar11;
  uVar20 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar11 != 0));
  lVar3 = (ulonglong)uVar20 * (ulonglong)uVar17;
  uVar37 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar24 + ((ulonglong)uVar12 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar2 = ((ulonglong)uVar20 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar37) ||
                   CARRY4(uVar12 + uVar37,(uint)CARRY4((uint)lVar3,(uint)lVar1)),
                   (int)((ulonglong)(lVar3 + lVar1) >> 0x20))) * 2;
  uVar17 = (uint)(lVar3 + lVar1) >> 0x1f | (uint)lVar2;
  uVar24 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar27 * (ulonglong)uVar17 >> 0x20);
  lVar1 = (ulonglong)uVar22 * (ulonglong)uVar24 + ((ulonglong)uVar22 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar43 = CARRY4((uint)((ulonglong)uVar27 * (ulonglong)uVar17),(uint)lVar1);
  lVar1 = (ulonglong)uVar27 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar20) || CARRY4(uVar12 + uVar20,(uint)bVar43),
                   uVar12 + uVar20 + (uint)bVar43);
  iVar11 = (int)lVar1;
  uVar12 = -iVar11;
  uVar20 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar11 != 0));
  lVar3 = (ulonglong)uVar20 * (ulonglong)uVar17;
  uVar37 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar24 + ((ulonglong)uVar12 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar2 = ((ulonglong)uVar20 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar37) ||
                   CARRY4(uVar12 + uVar37,(uint)CARRY4((uint)lVar3,(uint)lVar1)),
                   (int)((ulonglong)(lVar3 + lVar1) >> 0x20))) * 2;
  uVar17 = (uint)(lVar3 + lVar1) >> 0x1f | (uint)lVar2;
  uVar24 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar27 * (ulonglong)uVar17 >> 0x20);
  lVar1 = (ulonglong)uVar22 * (ulonglong)uVar24 + ((ulonglong)uVar22 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar1 >> 0x20);
  bVar43 = CARRY4((uint)((ulonglong)uVar27 * (ulonglong)uVar17),(uint)lVar1);
  lVar1 = (ulonglong)uVar27 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar20) || CARRY4(uVar12 + uVar20,(uint)bVar43),
                   uVar12 + uVar20 + (uint)bVar43);
  iVar11 = (int)lVar1;
  uVar12 = -iVar11;
  uVar20 = -((int)((ulonglong)lVar1 >> 0x20) + (uint)(iVar11 != 0));
  lVar1 = (ulonglong)uVar12 * (ulonglong)uVar24 + ((ulonglong)uVar12 * (ulonglong)uVar17 >> 0x20);
  uVar37 = (uint)((ulonglong)lVar1 >> 0x20);
  lVar3 = (ulonglong)uVar20 * (ulonglong)uVar17;
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar2 = ((ulonglong)uVar20 * (ulonglong)uVar24 +
          (ulonglong)
          CONCAT14(CARRY4(uVar37,uVar12) ||
                   CARRY4(uVar37 + uVar12,(uint)CARRY4((uint)lVar3,(uint)lVar1)),
                   (int)((ulonglong)(lVar1 + lVar3) >> 0x20))) * 2;
  uVar12 = (uint)(lVar1 + lVar3) >> 0x1f | (uint)lVar2;
  uVar25 = uVar12 - 1;
  uVar13 = (int)((ulonglong)lVar2 >> 0x20) - (uint)(uVar12 == 0);
  uVar38 = b.hi._4_4_ << 0xf | local_8c >> 0x11;
                    /* Unresolved local var: u64 Word_LoMask@[???]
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
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  uVar4 = (ulonglong)uVar22 * (ulonglong)uVar25;
  uVar24 = (uint)(uVar4 >> 0x20);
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
  uVar20 = (uint)((ulonglong)uVar38 * (ulonglong)uVar13 >> 0x20);
  uVar5 = (ulonglong)uVar38 * (ulonglong)uVar25;
  uVar39 = (uint)(uVar5 >> 0x20);
  lVar1 = (ulonglong)uVar38 * (ulonglong)uVar13 + ((ulonglong)uVar24 << 0x20 | uVar4 & 0xffffffff);
  uVar37 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar12 = local_8c << 0xf;
  uVar17 = (uint)((ulonglong)uVar12 * (ulonglong)uVar13 >> 0x20);
  lVar3 = (ulonglong)uVar12 * (ulonglong)uVar13 + ((ulonglong)uVar39 << 0x20 | uVar5 & 0xffffffff);
  uVar18 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar20 = (uint)(CARRY4(uVar20,uVar24) ||
                 CARRY4(uVar20 + uVar24,
                        (uint)CARRY4((uint)((ulonglong)uVar38 * (ulonglong)uVar13),(uint)uVar4)));
  uVar4 = (ulonglong)uVar27 * (ulonglong)uVar25;
  uVar35 = (uint)(uVar4 >> 0x20);
  bVar43 = CARRY4(uVar17,uVar39) ||
           CARRY4(uVar17 + uVar39,
                  (uint)CARRY4((uint)((ulonglong)uVar12 * (ulonglong)uVar13),(uint)uVar5));
  uVar17 = (uint)bVar43;
  lVar2 = lVar1 + (ulonglong)CONCAT14(bVar43,uVar18);
  uVar24 = (uint)lVar2;
  bVar44 = CARRY4(uVar37,uVar17) || CARRY4(uVar37 + uVar17,(uint)CARRY4((uint)lVar1,uVar18));
  uVar40 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar18 = uVar20 + bVar44;
  lVar1 = (ulonglong)uVar22 * (ulonglong)uVar13 + ((ulonglong)uVar35 << 0x20 | uVar4 & 0xffffffff);
  uVar38 = (uint)lVar1;
  uVar17 = uVar40 + uVar38;
  uVar39 = uVar18 + CARRY4(uVar40,uVar38);
  bVar45 = CARRY4((uint)lVar3,(uint)((ulonglong)uVar12 * (ulonglong)uVar25 >> 0x20));
  bVar43 = CARRY4(uVar24,(uint)bVar45);
  iVar31 = uVar24 + bVar45;
  bVar45 = CARRY4(uVar17,(uint)bVar43);
  iVar11 = uVar17 + bVar43;
  uVar12 = (uint)((ulonglong)uVar22 * (ulonglong)uVar13 >> 0x20);
  lVar1 = (ulonglong)uVar27 * (ulonglong)uVar13 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar35) ||
                   CARRY4(uVar12 + uVar35,
                          (uint)CARRY4((uint)((ulonglong)uVar22 * (ulonglong)uVar13),(uint)uVar4)),
                   (int)((ulonglong)lVar1 >> 0x20));
  uVar37 = (uint)lVar1;
  bVar42 = (((byte)(bVar45 << 2 | in_Q) & 0x1f) >> 2 & 1) != 0;
  iVar14 = uVar37 + uVar39 + (uint)bVar42;
  uVar17 = -iVar31;
  bVar43 = (uint)-iVar11 < (uint)(iVar31 == 0);
  uVar12 = -(iVar11 + (uint)(iVar31 != 0));
  uVar24 = -(iVar14 + (uint)!bVar43);
  uVar20 = -((int)((ulonglong)lVar1 >> 0x20) +
             (uint)CARRY4(uVar20,(uint)bVar44) + (uint)CARRY4(uVar18,(uint)CARRY4(uVar40,uVar38)) +
             (uint)CARRY4(uVar39,(uint)bVar45) +
             (uint)(CARRY4(uVar37,uVar39) || CARRY4(uVar37 + uVar39,(uint)bVar42)) +
            (uint)((uint)bVar43 <= (uint)-iVar14));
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
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  uVar4 = (ulonglong)uVar25 * (ulonglong)uVar20;
  uVar37 = (uint)(uVar4 >> 0x20);
  uVar5 = (ulonglong)uVar25 * (ulonglong)uVar24;
  uVar18 = (uint)(uVar5 >> 0x20);
  lVar1 = (ulonglong)uVar13 * (ulonglong)uVar24 + ((ulonglong)uVar37 << 0x20 | uVar4 & 0xffffffff);
  uVar27 = (uint)lVar1;
  uVar38 = (uint)((ulonglong)uVar13 * (ulonglong)uVar24 >> 0x20);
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
  lVar6 = (ulonglong)uVar13 * (ulonglong)uVar20 +
          (ulonglong)
          CONCAT14(CARRY4(uVar38,uVar37) ||
                   CARRY4(uVar38 + uVar37,
                          (uint)CARRY4((uint)((ulonglong)uVar13 * (ulonglong)uVar24),(uint)uVar4)),
                   (int)((ulonglong)lVar1 >> 0x20));
  uVar37 = (uint)lVar6;
  lVar1 = (ulonglong)uVar13 * (ulonglong)uVar12 + ((ulonglong)uVar18 << 0x20 | uVar5 & 0xffffffff);
  uVar22 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar13 * (ulonglong)uVar12 >> 0x20);
  uVar4 = (ulonglong)uVar25 * (ulonglong)uVar12;
  uVar24 = (uint)(uVar4 >> 0x20);
  lVar3 = (ulonglong)uVar13 * (ulonglong)uVar17 + ((ulonglong)uVar24 << 0x20 | uVar4 & 0xffffffff);
  uVar38 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar39 = (uint)((ulonglong)uVar13 * (ulonglong)uVar17 >> 0x20);
  uVar12 = (uint)(CARRY4(uVar20,uVar18) ||
                 CARRY4(uVar20 + uVar18,
                        (uint)CARRY4((uint)((ulonglong)uVar13 * (ulonglong)uVar12),(uint)uVar5)));
  bVar43 = CARRY4(uVar39,uVar24) ||
           CARRY4(uVar39 + uVar24,
                  (uint)CARRY4((uint)((ulonglong)uVar13 * (ulonglong)uVar17),(uint)uVar4));
  uVar20 = (uint)bVar43;
  lVar2 = lVar1 + (ulonglong)CONCAT14(bVar43,uVar38);
  uVar24 = (uint)lVar2;
  bVar42 = CARRY4(uVar22,uVar20) || CARRY4(uVar22 + uVar20,(uint)CARRY4((uint)lVar1,uVar38));
  uVar20 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar13 = uVar12 + bVar42;
  uVar38 = uVar20 + uVar27;
  uVar18 = uVar37 + uVar13 + (uint)CARRY4(uVar20,uVar27);
  bVar45 = CARRY4((uint)lVar3,(uint)((ulonglong)uVar25 * (ulonglong)uVar17 >> 0x20));
  bVar43 = CARRY4(uVar24,(uint)bVar45);
  uVar24 = uVar24 + bVar45;
  bVar45 = CARRY4(uVar38,(uint)bVar43);
  uVar38 = uVar38 + bVar43;
  uVar17 = uVar18 + bVar45;
  uVar26 = uVar24 - 2;
  bVar43 = uVar38 < (1 < uVar24);
  uVar23 = uVar38 - (1 >= uVar24);
  uVar32 = uVar17 - (uVar38 == 0 && !bVar43);
  uVar36 = ((uint)CARRY4(uVar12,(uint)bVar42) + (uint)CARRY4(uVar13,(uint)CARRY4(uVar20,uVar27)) +
            (int)((ulonglong)lVar6 >> 0x20) +
            (uint)(CARRY4(uVar37,uVar13) || CARRY4(uVar37 + uVar13,(uint)CARRY4(uVar20,uVar27))) +
           (uint)CARRY4(uVar18,(uint)bVar45)) -
           (uint)(uVar17 == 0 && (uVar38 != 0 || bVar43) <= uVar17);
                    /* Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???] */
  uVar39 = local_a8 >> 0x1e | local_98 << 2;
  uVar15 = local_a8 << 2 | local_90 >> 0x1e;
  uVar20 = (uint)((ulonglong)uVar36 * (ulonglong)uVar15 >> 0x20);
  uVar19 = local_9c << 2 | local_98 >> 0x1e | 0x40000;
  uVar4 = (ulonglong)uVar19 * (ulonglong)uVar23;
  uVar12 = (uint)(uVar4 >> 0x20);
  lVar1 = (ulonglong)uVar36 * (ulonglong)uVar15 + ((ulonglong)uVar12 << 0x20 | uVar4 & 0xffffffff);
  uVar17 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar20 = (uint)(CARRY4(uVar20,uVar12) ||
                 CARRY4(uVar20 + uVar12,
                        (uint)CARRY4((uint)((ulonglong)uVar36 * (ulonglong)uVar15),(uint)uVar4)));
  lVar3 = (ulonglong)uVar39 * (ulonglong)uVar32;
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar37 = (uint)(lVar1 + lVar3);
  bVar43 = CARRY4(uVar17,uVar12) || CARRY4(uVar17 + uVar12,(uint)CARRY4((uint)lVar1,(uint)lVar3));
  uVar38 = (uint)((ulonglong)(lVar1 + lVar3) >> 0x20);
  uVar16 = (uint)((ulonglong)uVar36 * (ulonglong)uVar19);
  uVar22 = uVar16 + uVar20 + (uint)bVar43;
  uVar13 = (uint)((ulonglong)uVar39 * (ulonglong)uVar26 >> 0x20);
  uVar12 = local_90 << 2;
  uVar4 = (ulonglong)uVar15 * (ulonglong)uVar23;
  uVar17 = (uint)(uVar4 >> 0x20);
  lVar1 = (ulonglong)uVar39 * (ulonglong)uVar26 + ((ulonglong)uVar17 << 0x20 | uVar4 & 0xffffffff);
  uVar24 = (uint)((ulonglong)lVar1 >> 0x20);
  uVar17 = (uint)(CARRY4(uVar13,uVar17) ||
                 CARRY4(uVar13 + uVar17,
                        (uint)CARRY4((uint)((ulonglong)uVar39 * (ulonglong)uVar26),(uint)uVar4)));
  lVar6 = (ulonglong)uVar12 * (ulonglong)uVar32;
  uVar13 = (uint)((ulonglong)lVar6 >> 0x20);
  bVar45 = CARRY4(uVar24,uVar13) || CARRY4(uVar24 + uVar13,(uint)CARRY4((uint)lVar1,(uint)lVar6));
  uVar13 = (uint)((ulonglong)(lVar1 + lVar6) >> 0x20);
  uVar24 = (uint)CARRY4(uVar17,(uint)bVar45);
  bVar42 = CARRY4(uVar37,uVar17) || CARRY4(uVar37 + uVar17,(uint)bVar45);
  uVar37 = uVar37 + uVar17 + (uint)bVar45;
  bVar45 = CARRY4(uVar38,uVar24) || CARRY4(uVar38 + uVar24,(uint)bVar42);
  uVar28 = uVar38 + uVar24 + (uint)bVar42;
  uVar41 = (uint)((ulonglong)uVar19 * (ulonglong)uVar32 >> 0x20);
  uVar24 = uVar22 + bVar45;
  uVar4 = (ulonglong)uVar36 * (ulonglong)uVar39;
  uVar25 = (uint)(uVar4 >> 0x20);
  lVar3 = (ulonglong)uVar19 * (ulonglong)uVar32 + ((ulonglong)uVar25 << 0x20 | uVar4 & 0xffffffff);
  uVar40 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar2 = lVar3 + CONCAT44(uVar24,uVar28);
  uVar38 = (uint)lVar2;
  lVar7 = (ulonglong)uVar36 * (ulonglong)uVar12;
  uVar29 = (uint)((ulonglong)lVar7 >> 0x20);
  uVar18 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar5 = (ulonglong)uVar39 * (ulonglong)uVar23;
  uVar27 = (uint)(uVar5 >> 0x20);
  lVar2 = (ulonglong)uVar19 * (ulonglong)uVar26 + ((ulonglong)uVar27 << 0x20 | uVar5 & 0xffffffff);
  uVar39 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar17 = (uint)((ulonglong)uVar19 * (ulonglong)uVar26 >> 0x20);
  uVar35 = (uint)((ulonglong)uVar15 * (ulonglong)uVar32 >> 0x20);
  uVar17 = (uint)(CARRY4(uVar17,uVar27) ||
                 CARRY4(uVar17 + uVar27,
                        (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar26),(uint)uVar5)));
  bVar42 = CARRY4(uVar39,uVar29) || CARRY4(uVar39 + uVar29,(uint)CARRY4((uint)lVar2,(uint)lVar7));
  uVar39 = (uint)((ulonglong)(lVar2 + lVar7) >> 0x20);
  uVar27 = uVar17 + bVar42;
  bVar44 = CARRY4(uVar39,uVar35) ||
           CARRY4(uVar39 + uVar35,
                  (uint)CARRY4((uint)(lVar2 + lVar7),(uint)((ulonglong)uVar15 * (ulonglong)uVar32)))
  ;
  lVar2 = (ulonglong)uVar15 * (ulonglong)uVar32 + lVar7 + lVar2;
  uVar29 = (uint)lVar2;
  uVar39 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar35 = uVar27 + bVar44;
  uVar27 = (uint)CARRY4(uVar17,(uint)bVar42) + (uint)CARRY4(uVar27,(uint)bVar44);
  uVar33 = uVar37 + uVar39;
  bVar42 = CARRY4(uVar38,uVar35) || CARRY4(uVar38 + uVar35,(uint)CARRY4(uVar37,uVar39));
  uVar39 = uVar38 + uVar35 + (uint)CARRY4(uVar37,uVar39);
  uVar38 = uVar18 + uVar27 + (uint)bVar42;
  uVar5 = (ulonglong)uVar12 * (ulonglong)uVar23;
  uVar17 = (uint)(uVar5 >> 0x20);
  uVar12 = (uint)((ulonglong)uVar15 * (ulonglong)uVar26 >> 0x20);
  uVar12 = (uint)(CARRY4(uVar12,uVar17) ||
                 CARRY4(uVar12 + uVar17,
                        (uint)CARRY4((uint)((ulonglong)uVar15 * (ulonglong)uVar26),(uint)uVar5)));
  bVar44 = CARRY4((uint)(lVar1 + lVar6),
                  (uint)((ulonglong)uVar15 * (ulonglong)uVar26 +
                         ((ulonglong)uVar17 << 0x20 | uVar5 & 0xffffffff) >> 0x20));
  uVar37 = uVar13 + uVar12 + (uint)bVar44;
  uVar12 = (uint)(CARRY4(uVar13,uVar12) || CARRY4(uVar13 + uVar12,(uint)bVar44));
  uVar17 = (uint)CARRY4(uVar12,(uint)CARRY4(uVar37,uVar29));
  bVar44 = CARRY4(uVar33,uVar12) || CARRY4(uVar33 + uVar12,(uint)CARRY4(uVar37,uVar29));
  uVar12 = uVar33 + uVar12 + (uint)CARRY4(uVar37,uVar29);
  bVar46 = CARRY4(uVar39,uVar17) || CARRY4(uVar39 + uVar17,(uint)bVar44);
  uVar17 = uVar39 + uVar17 + (uint)bVar44;
  uVar37 = uVar38 + bVar46;
  uVar20 = (uint)CARRY4(uVar20,(uint)bVar43) + (int)((ulonglong)uVar36 * (ulonglong)uVar19 >> 0x20)
           + (uint)(CARRY4(uVar16,uVar20) || CARRY4(uVar16 + uVar20,(uint)bVar43)) +
           (uint)CARRY4(uVar22,(uint)bVar45) +
           (uint)(CARRY4(uVar41,uVar25) ||
                 CARRY4(uVar41 + uVar25,
                        (uint)CARRY4((uint)((ulonglong)uVar19 * (ulonglong)uVar32),(uint)uVar4))) +
           (uint)(CARRY4(uVar24,uVar40) || CARRY4(uVar24 + uVar40,(uint)CARRY4(uVar28,(uint)lVar3)))
           + (uint)(CARRY4(uVar18,uVar27) || CARRY4(uVar18 + uVar27,(uint)bVar42)) +
           (uint)CARRY4(uVar38,(uint)bVar46);
  local_b8 = local_b8 + (uVar21 - uVar30);
  if (uVar20 < 0x20000) {
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product44@[???] */
    uVar21 = (uint)((ulonglong)local_8c * (ulonglong)uVar17 >> 0x20);
    uVar4 = (ulonglong)b.hi._4_4_ * (ulonglong)uVar12;
    uVar30 = (uint)(uVar4 >> 0x20);
    lVar1 = (ulonglong)local_8c * (ulonglong)uVar17 +
            ((ulonglong)uVar30 << 0x20 | uVar4 & 0xffffffff);
    uVar24 = (uint)lVar1;
    lVar1 = (ulonglong)in_stack_00000010 * (ulonglong)uVar12 +
            (ulonglong)b.hi._4_4_ * (ulonglong)uVar17 + (ulonglong)local_8c * (ulonglong)uVar37 +
            (ulonglong)
            CONCAT14(CARRY4(uVar21,uVar30) ||
                     CARRY4(uVar21 + uVar30,
                            (uint)CARRY4((uint)((ulonglong)local_8c * (ulonglong)uVar17),(uint)uVar4
                                        )),(int)((ulonglong)lVar1 >> 0x20));
    uVar30 = (uint)lVar1;
    iVar31 = (int)((ulonglong)local_8c * (ulonglong)uVar12);
    uVar21 = (uint)((ulonglong)local_8c * (ulonglong)uVar12 >> 0x20);
    iVar10 = uVar30 + CARRY4(uVar24,uVar21);
    local_b8 = local_b8 + -1;
    bVar43 = -(uVar24 + uVar21) < (uint)(iVar31 == 0);
    iVar11 = uVar24 + uVar21 + (uint)(iVar31 != 0);
    iVar14 = iVar10 + (uint)!bVar43;
    iVar10 = local_90 * 0x20000 -
             (b.hi._4_4_ * uVar37 +
              uVar17 * in_stack_00000010 + local_8c * uVar20 + uVar12 * local_58[3] +
              (int)((ulonglong)lVar1 >> 0x20) + (uint)CARRY4(uVar30,(uint)CARRY4(uVar24,uVar21)) +
             (uint)((uint)bVar43 <= (uint)-iVar10));
    uVar21 = uVar20;
    uVar30 = uVar37;
    if (0x3fff < local_b8) goto LAB_0004cbd4;
LAB_0004ca9c:
    uVar37 = -iVar31;
    uVar24 = -iVar11;
    uVar20 = -iVar14;
    if (-0x3fff < local_b8) {
                    /* Unresolved local var: u128 absResult@[???] */
      uVar38 = iVar10 << 1 | uVar20 >> 0x1f;
      uVar24 = iVar14 * -2 | uVar24 >> 0x1f;
      uVar20 = (uVar21 & 0xffff) + (local_b8 + 0x3fff) * 0x10000;
      bVar43 = CARRY4(uVar17,(uint)(0xfffffffe < uVar12));
      uVar21 = iVar11 * -2 | uVar37 >> 0x1f;
      bVar45 = (uint)(in_stack_00000010 < uVar24 ||
                     uVar24 - in_stack_00000010 <
                     (uint)(b.hi._4_4_ < uVar21 ||
                           uVar21 - b.hi._4_4_ < (uint)(local_8c <= (uint)(iVar31 * -2)))) <=
               uVar38 - local_58[3];
      uVar21 = uVar20 + CARRY4(uVar30,(uint)bVar43);
      b.lo._0_4_ = uVar30 + bVar43;
      if (uVar38 <= local_58[3] && bVar45) {
        uVar21 = uVar20;
        b.lo._0_4_ = uVar30;
      }
      uVar34 = uVar21 | uVar34;
      b.hi._0_4_ = uVar12 + 1;
      b.hi._4_4_ = uVar17 + (0xfffffffe < uVar12);
      if (uVar38 <= local_58[3] && bVar45) {
        b.hi._0_4_ = uVar12;
        b.hi._4_4_ = uVar17;
      }
      goto LAB_0004d000;
    }
    if (local_b8 + 0x3fff != 0) {
                    /* Unresolved local var: u7 shiftAmount@[???]
                       Unresolved local var: u128 roundedQuotient@[???]
                       Unresolved local var: u128 denormQuotient@[???] */
      uVar38 = 2 - local_b8;
      if ((uVar38 & 0x7f) < 0x71) {
        uVar20 = iVar10 << 1 | uVar20 >> 0x1f;
        uVar13 = iVar14 * -2 | uVar24 >> 0x1f;
        local_6c = 0;
        local_70 = 0;
        local_74 = 0;
        local_78 = 0;
        bVar43 = CARRY4(uVar17,(uint)(0xfffffffe < uVar12));
        uVar24 = iVar11 * -2 | uVar37 >> 0x1f;
        uVar37 = uVar38 & 0x1f;
        local_88[0] = uVar12 + 1;
        local_88[1] = uVar17 + (0xfffffffe < uVar12);
        local_88[2] = uVar30 + bVar43;
        local_88[3] = uVar21 + CARRY4(uVar30,(uint)bVar43);
        if (uVar20 < local_58[3] ||
            local_58[3] - uVar20 <
            (uint)(uVar13 < in_stack_00000010 ||
                  in_stack_00000010 - uVar13 <
                  (uint)(uVar24 < b.hi._4_4_ ||
                        b.hi._4_4_ - uVar24 < (uint)((uint)(iVar31 * -2) <= local_8c)))) {
          local_88[0] = uVar12;
          local_88[1] = uVar17;
          local_88[2] = uVar30;
          local_88[3] = uVar21;
        }
        uVar21 = uVar37 ^ 0x1f;
        uVar12 = (uVar38 & 0x7f) >> 5;
        b.hi._4_4_ = local_88[uVar12 + 1] >> uVar37 | (local_88[uVar12 + 2] << 1) << uVar21;
        b.hi._0_4_ = local_88[uVar12] >> uVar37 | (local_88[uVar12 + 1] << 1) << uVar21;
        b.lo._0_4_ = local_88[uVar12 + 2] >> uVar37 | (local_88[uVar12 + 3] << 1) << uVar21;
        uVar34 = local_88[uVar12 + 3] >> uVar37 & 0xffff | uVar34;
      }
      else {
        b.hi._0_4_ = 0;
        b.hi._4_4_ = 0;
        b.lo._0_4_ = 0;
      }
      goto LAB_0004d000;
    }
                    /* Unresolved local var: u128 absResult@[???] */
    uVar38 = iVar10 << 1 | uVar20 >> 0x1f;
    uVar13 = iVar14 * -2 | uVar24 >> 0x1f;
    bVar43 = CARRY4(uVar17,(uint)(0xfffffffe < uVar12));
    uVar24 = iVar11 * -2 | uVar37 >> 0x1f;
    uVar20 = b.hi._4_4_ - uVar24;
    bVar45 = uVar24 < b.hi._4_4_;
    uVar24 = (uVar21 & 0xffff) + (uint)CARRY4(uVar30,(uint)bVar43);
    b.hi._0_4_ = uVar12 + 1;
    b.hi._4_4_ = uVar17 + (0xfffffffe < uVar12);
    b.lo._0_4_ = uVar30 + bVar43;
    if (uVar38 < local_58[3] ||
        local_58[3] - uVar38 <
        (uint)(uVar13 < in_stack_00000010 ||
              in_stack_00000010 - uVar13 <
              (uint)(bVar45 || uVar20 < ((uint)(iVar31 * -2) <= local_8c)))) {
      uVar24 = uVar21 & 0xffff;
      b.hi._0_4_ = uVar12;
      b.hi._4_4_ = uVar17;
      b.lo._0_4_ = uVar30;
    }
    if (uVar24 < 0x10000) {
      uVar34 = uVar24 | uVar34;
      goto LAB_0004d000;
    }
    uVar34 = uVar34 | 0x10000;
  }
  else {
    uVar21 = uVar20 >> 1;
    uVar30 = (uint)((byte)uVar20 & 1) << 0x1f | uVar37 >> 1;
    bVar8 = (byte)uVar17;
    uVar17 = uVar17 >> 1 | uVar37 * -0x80000000;
    uVar12 = (uint)(bVar8 & 1) << 0x1f | uVar12 >> 1;
                    /* Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product44@[???] */
    uVar24 = (uint)((ulonglong)local_8c * (ulonglong)uVar17 >> 0x20);
    uVar4 = (ulonglong)b.hi._4_4_ * (ulonglong)uVar12;
    uVar37 = (uint)(uVar4 >> 0x20);
    lVar1 = (ulonglong)local_8c * (ulonglong)uVar17 +
            ((ulonglong)uVar37 << 0x20 | uVar4 & 0xffffffff);
    uVar38 = (uint)lVar1;
    lVar1 = (ulonglong)local_8c * (ulonglong)uVar30 + (ulonglong)b.hi._4_4_ * (ulonglong)uVar17 +
            (ulonglong)in_stack_00000010 * (ulonglong)uVar12 +
            (ulonglong)
            CONCAT14(CARRY4(uVar24,uVar37) ||
                     CARRY4(uVar24 + uVar37,
                            (uint)CARRY4((uint)((ulonglong)local_8c * (ulonglong)uVar17),(uint)uVar4
                                        )),(int)((ulonglong)lVar1 >> 0x20));
    uVar37 = (uint)lVar1;
    iVar31 = (int)((ulonglong)local_8c * (ulonglong)uVar12);
    uVar24 = (uint)((ulonglong)local_8c * (ulonglong)uVar12 >> 0x20);
    iVar10 = uVar37 + CARRY4(uVar38,uVar24);
    bVar43 = -(uVar38 + uVar24) < (uint)(iVar31 == 0);
    iVar11 = uVar38 + uVar24 + (uint)(iVar31 != 0);
    iVar14 = iVar10 + (uint)!bVar43;
    iVar10 = local_90 * 0x10000 -
             (uVar17 * in_stack_00000010 +
              b.hi._4_4_ * uVar30 + uVar12 * local_58[3] + local_8c * (uVar20 >> 1) +
              (int)((ulonglong)lVar1 >> 0x20) + (uint)CARRY4(uVar37,(uint)CARRY4(uVar38,uVar24)) +
             (uint)((uint)bVar43 <= (uint)-iVar10));
    if (local_b8 < 0x4000) goto LAB_0004ca9c;
LAB_0004cbd4:
    uVar34 = uVar34 | 0x7fff0000;
  }
  b.hi._0_4_ = 0;
  b.hi._4_4_ = 0;
  b.lo._0_4_ = 0;
LAB_0004d000:
  *puVar9 = (uint)b.hi;
  puVar9[1] = b.hi._4_4_;
  puVar9[2] = (uint)b.lo;
  puVar9[3] = uVar34;
  return;
}

