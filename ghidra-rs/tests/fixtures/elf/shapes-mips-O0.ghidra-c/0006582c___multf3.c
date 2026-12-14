
void __multf3(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  bool bVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  longlong lVar11;
  uint uVar12;
  int iVar13;
  uint *puVar14;
  int iVar15;
  uint uVar16;
  uint *puVar17;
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
  uint in_stack_00000020;
  uint in_stack_00000024;
  uint local_10c;
  int local_104;
  uint local_e8 [47];
  uint local_2c;
  
  local_e8[0x29] = a.hi._4_4_;
  local_e8[0x28] = (uint)a.hi;
  puVar14 = (uint *)a.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 bSignificand@[???]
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
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u128 productHi@[???]
                       Unresolved local var: u128 productLo@[???]
                       Unresolved local var: u128 result@[???] */
  uVar19 = (in_stack_00000024 & 0x7fffffff) >> 0x10;
  local_e8[0x23] = in_stack_00000024 & 0xffff;
  uVar12 = (b.lo._4_4_ & 0x7fffffff) >> 0x10;
  local_2c = (in_stack_00000024 ^ b.lo._4_4_) & 0x80000000;
  local_e8[0x2b] = b.lo._4_4_ & 0xffff;
  if ((uVar12 - 0x7fff < 0xffff8002) || (uVar19 - 0x7fff < 0xffff8002)) {
    uVar21 = b.lo._4_4_ & 0x7fffffff;
    bVar7 = uVar21 >> 0x10 < 0x7fff;
    if ((uint)b.lo == 0 && uVar21 == 0x7fff0000) {
      bVar7 = local_e8[0x29] == 0 && local_e8[0x28] == 0;
    }
    if (bVar7) {
      uVar16 = in_stack_00000024 & 0x7fffffff;
      bVar7 = uVar16 >> 0x10 < 0x7fff;
      if (in_stack_00000020 == 0 && uVar16 == 0x7fff0000) {
        bVar7 = b.hi._4_4_ == 0 && (uint)b.hi == 0;
      }
      if (bVar7) {
        if ((local_e8[0x28] == 0 && (uint)b.lo == 0) &&
            (local_e8[0x29] == 0 && uVar21 == 0x7fff0000)) {
          if (((uint)b.hi == 0 && in_stack_00000020 == 0) && (b.hi._4_4_ == 0 && uVar16 == 0)) {
            puVar17 = &__anon_973085941;
            goto LAB_000660c8;
          }
          local_e8[0x2d] = 0;
          local_e8[0x2c] = 0;
          b.lo._0_4_ = 0;
          local_2c = local_2c | 0x7fff0000;
        }
        else if (((uint)b.hi == 0 && in_stack_00000020 == 0) &&
                 (b.hi._4_4_ == 0 && uVar16 == 0x7fff0000)) {
          if ((local_e8[0x28] == 0 && (uint)b.lo == 0) && (local_e8[0x29] == 0 && uVar21 == 0)) {
            puVar17 = &__anon_973085941;
            goto LAB_000660c8;
          }
          local_e8[0x2d] = 0;
          local_e8[0x2c] = 0;
          b.lo._0_4_ = 0;
          local_2c = local_2c | 0x7fff0000;
        }
        else if ((local_e8[0x28] == 0 && (uint)b.lo == 0) && (local_e8[0x29] == 0 && uVar21 == 0)) {
          local_e8[0x2d] = 0;
          local_e8[0x2c] = 0;
          b.lo._0_4_ = 0;
        }
        else {
          if (((uint)b.hi != 0 || in_stack_00000020 != 0) || (b.hi._4_4_ != 0 || uVar16 != 0)) {
            local_104 = 0;
            if (((uint)b.lo != 0 || uVar21 != 0x10000) && uVar21 >> 0x10 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
              local_e8[0x2a] = (uint)b.lo;
              local_e8[0x27] = 0;
              local_e8[0x26] = 0;
              local_e8[0x25] = 0;
              local_e8[0x24] = 0;
              iVar15 = LZCOUNT((uint)b.lo) + 0x20;
              if (local_e8[0x2b] != 0) {
                iVar15 = LZCOUNT(local_e8[0x2b]);
              }
              iVar13 = LZCOUNT(local_e8[0x28]) + 0x20;
              if (local_e8[0x29] != 0) {
                iVar13 = LZCOUNT(local_e8[0x29]);
              }
              iVar13 = iVar13 + 0x40;
              if ((uint)b.lo != 0 || local_e8[0x2b] != 0) {
                iVar13 = iVar15;
              }
              uVar18 = iVar13 - 0xf;
              uVar22 = uVar18 & 0x1f ^ 0x1f;
              iVar15 = -(uVar18 >> 3 & 0xc);
              uVar23 = *(uint *)((int)local_e8 + iVar15 + 0xa8);
              uVar25 = *(uint *)((int)local_e8 + iVar15 + 0xa4);
              uVar21 = *(uint *)((int)local_e8 + iVar15 + 0xa0);
              local_e8[0x28] = uVar21 << (uVar18 & 0x1f);
              local_e8[0x2b] =
                   *(int *)((int)local_e8 + iVar15 + 0xac) << (uVar18 & 0x1f) |
                   (uVar23 >> 1) >> uVar22;
              local_e8[0x29] = uVar25 << (uVar18 & 0x1f) | (uVar21 >> 1) >> uVar22;
              local_104 = 1 - (uVar18 & 0xff);
              b.lo._0_4_ = uVar23 << (uVar18 & 0x1f) | (uVar25 >> 1) >> uVar22;
            }
            if (!(in_stack_00000020 == 0 && uVar16 == 0x10000 || uVar16 >> 0x10 != 0)) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
              local_e8[0x20] = (uint)b.hi;
              local_e8[0x21] = b.hi._4_4_;
              local_e8[0x1f] = 0;
              local_e8[0x1e] = 0;
              local_e8[0x1d] = 0;
              local_e8[0x1c] = 0;
              iVar15 = LZCOUNT(in_stack_00000020) + 0x20;
              if (local_e8[0x23] != 0) {
                iVar15 = LZCOUNT(local_e8[0x23]);
              }
              iVar13 = LZCOUNT((uint)b.hi) + 0x20;
              if (b.hi._4_4_ != 0) {
                iVar13 = LZCOUNT(b.hi._4_4_);
              }
              iVar13 = iVar13 + 0x40;
              if (in_stack_00000020 != 0 || local_e8[0x23] != 0) {
                iVar13 = iVar15;
              }
              uVar21 = iVar13 - 0xf;
              uVar18 = uVar21 & 0x1f ^ 0x1f;
              iVar15 = -(uVar21 >> 3 & 0xc);
              uVar23 = *(uint *)((int)local_e8 + iVar15 + 0x80);
              uVar16 = *(uint *)((int)local_e8 + iVar15 + 0x88);
              uVar22 = *(uint *)((int)local_e8 + iVar15 + 0x84);
              b.hi._0_4_ = uVar23 << (uVar21 & 0x1f);
              in_stack_00000020 = uVar16 << (uVar21 & 0x1f) | (uVar22 >> 1) >> uVar18;
              b.hi._4_4_ = uVar22 << (uVar21 & 0x1f) | (uVar23 >> 1) >> uVar18;
              local_e8[0x23] =
                   *(int *)((int)local_e8 + iVar15 + 0x8c) << (uVar21 & 0x1f) |
                   (uVar16 >> 1) >> uVar18;
              local_104 = (local_104 - (uVar21 & 0xff)) + 1;
            }
            goto LAB_000658dc;
          }
          local_e8[0x2d] = 0;
          local_e8[0x2c] = 0;
          b.lo._0_4_ = 0;
        }
      }
      else {
        local_e8[0x2c] = (uint)b.hi;
        local_e8[0x2d] = b.hi._4_4_;
        local_2c = in_stack_00000024 | 0x8000;
        b.lo._0_4_ = in_stack_00000020;
      }
    }
    else {
      local_e8[0x2c] = local_e8[0x28];
      local_e8[0x2d] = local_e8[0x29];
      local_2c = b.lo._4_4_ | 0x8000;
    }
  }
  else {
    local_104 = 0;
LAB_000658dc:
    uVar25 = (uint)b.hi << 0xf;
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product11@[???] */
    local_e8[0x2b] = local_e8[0x2b] | 0x10000;
    uVar32 = b.hi._4_4_ << 0xf | (uint)b.hi >> 0x11;
    lVar4 = (ulonglong)local_e8[0x2b] * (ulonglong)uVar25;
    uVar21 = (uint)((ulonglong)lVar4 >> 0x20);
    uVar30 = b.hi._4_4_ >> 0x11 | in_stack_00000020 << 0xf;
    uVar22 = local_e8[0x23] << 0xf | in_stack_00000020 >> 0x11 | 0x80000000;
    lVar5 = (ulonglong)uVar25 * (ulonglong)local_e8[0x29];
    uVar16 = (uint)((ulonglong)lVar5 >> 0x20);
    lVar6 = (ulonglong)(uint)b.lo * (ulonglong)uVar25;
    lVar8 = lVar4 + (ulonglong)(uint)b.lo * (ulonglong)uVar32;
    lVar9 = lVar5 + (ulonglong)uVar32 * (ulonglong)local_e8[0x28];
    uVar26 = (uint)lVar9;
    uVar23 = (uint)((ulonglong)lVar8 >> 0x20);
    lVar10 = (ulonglong)uVar22 * (ulonglong)local_e8[0x28] + lVar8;
    uVar18 = (uint)((ulonglong)lVar9 >> 0x20);
    uVar28 = (uint)((ulonglong)lVar10 >> 0x20);
    local_104 = uVar12 + uVar19 + local_104;
    bVar7 = uVar18 < uVar16;
    if (uVar18 == uVar16) {
      bVar7 = uVar26 < (uint)lVar5;
    }
    iVar15 = local_104 + -0x3fff;
    lVar9 = (ulonglong)uVar32 * (ulonglong)local_e8[0x29] + lVar6;
    local_e8[0] = (uint)((ulonglong)uVar25 * (ulonglong)local_e8[0x28]);
    lVar11 = lVar9 + (ulonglong)uVar30 * (ulonglong)local_e8[0x28];
    uVar27 = (uint)lVar11;
    lVar5 = (ulonglong)uVar30 * (ulonglong)local_e8[0x29] + lVar10;
    local_e8[3] = (uint)lVar5;
    local_10c = (uint)((ulonglong)lVar6 >> 0x20);
    uVar24 = (uint)((ulonglong)lVar5 >> 0x20);
    uVar12 = (uint)((ulonglong)lVar9 >> 0x20);
    uVar20 = (uint)(uVar27 + uVar18 < uVar27);
    lVar5 = (ulonglong)uVar30 * (ulonglong)local_e8[0x2b];
    uVar19 = (uint)((ulonglong)lVar5 >> 0x20);
    uVar16 = (uint)((ulonglong)lVar11 >> 0x20);
    bVar3 = uVar12 < local_10c;
    if (uVar12 == local_10c) {
      bVar3 = (uint)lVar9 < (uint)lVar6;
    }
    local_e8[1] = uVar26 + (int)((ulonglong)uVar25 * (ulonglong)local_e8[0x28] >> 0x20);
    bVar2 = uVar16 < uVar12;
    if (uVar16 == uVar12) {
      bVar2 = uVar27 < (uint)lVar9;
    }
    uVar12 = uVar16 + bVar7 + uVar20;
    bVar7 = uVar24 < uVar28;
    if (uVar24 == uVar28) {
      bVar7 = local_e8[3] < (uint)lVar10;
    }
    local_e8[3] = uVar12 + local_e8[3];
    bVar1 = uVar28 < uVar23;
    if (uVar28 == uVar23) {
      bVar1 = (uint)lVar10 < (uint)lVar8;
    }
    uVar28 = (uint)bVar3 + (uint)bVar2;
    uVar25 = (uint)(uVar12 < uVar16);
    if (uVar12 == uVar16) {
      uVar25 = uVar20;
    }
    lVar6 = (ulonglong)uVar22 * (ulonglong)local_e8[0x29];
    uVar16 = (uint)((ulonglong)lVar6 >> 0x20);
    bVar2 = uVar23 < uVar21;
    if (uVar23 == uVar21) {
      bVar2 = (uint)lVar8 < (uint)lVar4;
    }
    lVar8 = lVar5 + (ulonglong)uVar22 * (ulonglong)(uint)b.lo;
    uVar21 = (uint)lVar8;
    lVar4 = (ulonglong)local_e8[0x2b] * (ulonglong)uVar32 + lVar6;
    uVar31 = (uint)lVar4;
    uVar20 = (uint)bVar2 + (uint)bVar1;
    uVar29 = uVar31 + (int)((ulonglong)uVar30 * (ulonglong)(uint)b.lo);
    uVar32 = (uint)((ulonglong)lVar8 >> 0x20);
    uVar12 = uVar25 + (local_e8[3] < uVar12);
    uVar23 = uVar29 + uVar28;
    uVar33 = (uint)((ulonglong)lVar4 >> 0x20);
    uVar24 = uVar23 + uVar24;
    bVar1 = uVar32 < uVar19;
    if (uVar32 == uVar19) {
      bVar1 = uVar21 < (uint)lVar5;
    }
    local_e8[0x18] = uVar24 + uVar12;
    uVar19 = uVar33 + (int)((ulonglong)uVar30 * (ulonglong)(uint)b.lo >> 0x20) +
             (uint)(uVar29 < uVar31);
    uVar21 = uVar19 + uVar21;
    uVar28 = uVar21 + (uVar28 < bVar3) + (uint)(uVar23 < uVar29);
    local_e8[2] = (uint)(local_e8[1] < uVar26) + uVar27 + uVar18;
    uVar18 = uVar28 + uVar20 + bVar7 + (uint)(uVar24 < uVar23);
    local_e8[0x19] = uVar18 + (uVar12 < uVar25) + (uint)(local_e8[0x18] < uVar24);
    local_e8[3] = local_e8[3] + (local_e8[2] < (local_e8[1] < uVar26));
    local_e8[0x1a] = (uint)(local_e8[0x19] < uVar18);
    if (local_e8[0x19] == uVar18) {
      local_e8[0x1a] = (uint)(local_e8[0x18] < uVar24);
    }
    uVar12 = (uint)(uVar18 < uVar28);
    if (uVar18 == uVar28) {
      uVar12 = (uint)(uVar24 < uVar23);
    }
    uVar18 = (uint)(uVar28 < uVar21);
    if (uVar28 == uVar21) {
      uVar18 = (uint)(uVar23 < uVar29);
    }
    bVar3 = uVar33 < uVar16;
    if (uVar33 == uVar16) {
      bVar3 = uVar31 < (uint)lVar6;
    }
    uVar16 = (uint)(uVar19 < uVar33);
    if (uVar19 == uVar33) {
      uVar16 = (uint)(uVar29 < uVar31);
    }
    uVar16 = bVar3 + uVar16;
    uVar23 = uVar16 + (int)((ulonglong)uVar22 * (ulonglong)local_e8[0x2b]);
    uVar32 = uVar23 + uVar32;
    uVar21 = uVar32 + (uVar21 < uVar19);
    uVar18 = uVar21 + uVar18;
    uVar19 = uVar18 + (uint)(uVar20 < bVar2) + (uint)(uVar20 + bVar7 < uVar20);
    uVar12 = uVar19 + uVar12;
    local_e8[0x1a] = uVar12 + local_e8[0x1a];
    local_e8[0x1b] =
         (uint)(uVar16 < bVar3) + (int)((ulonglong)uVar22 * (ulonglong)local_e8[0x2b] >> 0x20) +
         (uint)(uVar23 < uVar16) + (uint)bVar1 + (uint)(uVar32 < uVar23) + (uint)(uVar21 < uVar32) +
         (uint)(uVar18 < uVar21) + (uint)(uVar19 < uVar18) + (uint)(uVar12 < uVar19) +
         (uint)(local_e8[0x1a] < uVar12);
    if ((local_e8[0x1b] & 0x10000) == 0) {
      uVar19 = local_e8[0x1a] >> 0x1f;
      uVar21 = local_e8[0x19] >> 0x1f;
      uVar12 = local_e8[2] >> 0x1f;
      local_e8[0x19] = local_e8[0x19] * 2 | local_e8[0x18] >> 0x1f;
      local_e8[0x1a] = local_e8[0x1a] * 2 | uVar21;
      uVar21 = local_e8[1] >> 0x1f;
      local_e8[1] = local_e8[1] * 2 | local_e8[0] >> 0x1f;
      local_e8[2] = local_e8[2] * 2 | uVar21;
      local_e8[0] = local_e8[0] << 1;
      local_e8[0x1b] = local_e8[0x1b] * 2 | uVar19;
      local_e8[0x18] = local_e8[0x18] * 2 | local_e8[3] >> 0x1f;
      local_e8[3] = local_e8[3] * 2 | uVar12;
    }
    else {
      iVar15 = local_104 + -0x3ffe;
    }
    if (iVar15 < 0x7fff) {
      if (iVar15 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
        uVar19 = 1 - iVar15;
        if (0x7f < uVar19) {
          local_e8[0x2d] = 0;
          local_e8[0x2c] = 0;
          b.lo._0_4_ = 0;
          goto LAB_000660c0;
        }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
        uVar12 = iVar15 - 1;
        uVar21 = (uVar12 & 0x60) >> 3;
        iVar15 = -uVar21;
        iVar13 = -uVar21;
        local_e8[4] = local_e8[0];
        local_e8[6] = local_e8[2];
        local_e8[7] = local_e8[3];
        local_e8[5] = local_e8[1];
        uVar26 = uVar19 >> 3 & 0xc;
        uVar25 = uVar19 & 0x1f ^ 0x1f;
        local_e8[0xb] = 0;
        local_e8[10] = 0;
        local_e8[9] = 0;
        local_e8[8] = 0;
        uVar22 = *(uint *)((int)local_e8 + uVar26 + 0x14);
        uVar27 = *(uint *)((int)local_e8 + uVar26 + 0x18);
        local_e8[0xd] = local_e8[0x19];
        uVar21 = *(uint *)((int)local_e8 + iVar15 + 4) |
                 *(uint *)((int)local_e8 + iVar15 + 8) | *(uint *)((int)local_e8 + iVar15);
        uVar28 = *(uint *)((int)local_e8 + uVar26 + 0x1c);
        local_e8[0xe] = local_e8[0x1a];
        local_e8[0xc] = local_e8[0x18];
        local_e8[0xf] = local_e8[0x1b];
        local_e8[0x17] = 0;
        local_e8[0x16] = 0;
        local_e8[0x15] = 0;
        local_e8[0x14] = 0;
        uVar18 = uVar12 & 0x1f ^ 0x1f;
        uVar16 = *(uint *)((int)local_e8 + iVar13 + 100);
        uVar29 = *(uint *)((int)local_e8 + iVar13 + 0x68);
        uVar30 = *(uint *)((int)local_e8 + iVar13 + 0x60);
        local_e8[0x13] = 0;
        local_e8[0x12] = 0;
        local_e8[0x11] = 0;
        local_e8[0x10] = 0;
        uVar32 = *(uint *)((int)local_e8 + uVar26 + 0x34);
        uVar23 = *(uint *)((int)local_e8 + uVar26 + 0x38);
        uVar24 = *(uint *)((int)local_e8 + uVar26 + 0x3c);
        local_e8[2] = uVar29 << (uVar12 & 0x1f) | (uVar16 >> 1) >> uVar18 |
                      uVar27 >> (uVar19 & 0x1f) | (uVar28 << 1) << uVar25;
        uVar20 = uVar24 >> (uVar19 & 0x1f);
        local_e8[1] = uVar16 << (uVar12 & 0x1f) | (uVar30 >> 1) >> uVar18 |
                      uVar22 >> (uVar19 & 0x1f) | (uVar27 << 1) << uVar25;
        local_e8[0] = uVar30 << (uVar12 & 0x1f) |
                      *(uint *)((int)local_e8 + uVar26 + 0x10) >> (uVar19 & 0x1f) |
                      (uVar22 << 1) << uVar25 |
                      (uint)((uVar21 | *(uint *)((int)local_e8 + iVar15 + 0xc)) << (uVar12 & 0x1f)
                             != 0 || (uVar21 >> 1) >> uVar18 != 0);
        local_e8[0x19] = uVar32 >> (uVar19 & 0x1f) | (uVar23 << 1) << uVar25;
        local_e8[0x1a] = uVar23 >> (uVar19 & 0x1f) | (uVar24 << 1) << uVar25;
        local_e8[0x18] =
             *(uint *)((int)local_e8 + uVar26 + 0x30) >> (uVar19 & 0x1f) | (uVar32 << 1) << uVar25;
        local_e8[3] = *(int *)((int)local_e8 + iVar13 + 0x6c) << (uVar12 & 0x1f) |
                      (uVar29 >> 1) >> uVar18 | uVar28 >> (uVar19 & 0x1f);
      }
      else {
        uVar20 = local_e8[0x1b] & 0xffff | iVar15 << 0x10;
      }
      uVar19 = local_e8[1];
      if (local_e8[1] == 0) {
        uVar19 = local_e8[0];
      }
      uVar12 = local_e8[3] ^ 0x80000000;
      bVar7 = 0x80000000 < local_e8[3];
      if (uVar12 == 0) {
        bVar7 = local_e8[2] != 0;
      }
      if (local_e8[2] == 0 && uVar12 == 0) {
        bVar7 = uVar19 != 0;
      }
      uVar21 = local_e8[0x18] + bVar7;
      uVar19 = ((local_e8[0] == 0 && local_e8[2] == 0) && (local_e8[1] == 0 && uVar12 == 0)) &
               uVar21;
      local_e8[0x2c] = uVar19 + uVar21;
      local_e8[0x2d] = local_e8[0x19] + (uVar21 < local_e8[0x18]);
      uVar12 = (uint)(local_e8[0x2c] < uVar19);
      uVar19 = (uint)(local_e8[0x2d] < local_e8[0x19]);
      local_e8[0x2d] = local_e8[0x2d] + uVar12;
      if (uVar21 < local_e8[0x18] == 0) {
        uVar19 = 0;
      }
      if (local_e8[0x2d] != 0) {
        uVar12 = 0;
      }
      uVar19 = local_e8[0x1a] + uVar19;
      b.lo._0_4_ = uVar19 + uVar12;
      local_2c = uVar20 + (uVar19 < local_e8[0x1a]) + (uint)((uint)b.lo < uVar19) | local_2c;
    }
    else {
      local_e8[0x2d] = 0;
      local_e8[0x2c] = 0;
      b.lo._0_4_ = 0;
      local_2c = local_2c | 0x7fff0000;
    }
  }
LAB_000660c0:
  puVar17 = local_e8 + 0x2c;
  local_e8[0x2e] = (uint)b.lo;
LAB_000660c8:
  uVar21 = puVar17[2];
  uVar19 = *puVar17;
  uVar12 = puVar17[1];
  puVar14[3] = puVar17[3];
  puVar14[2] = uVar21;
  puVar14[1] = uVar12;
  *puVar14 = uVar19;
  return;
}

