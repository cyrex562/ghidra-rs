
void __mulxf3(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  undefined2 uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  bool bVar5;
  bool bVar6;
  ushort uVar7;
  undefined4 uVar8;
  undefined4 *puVar9;
  uint uVar10;
  uint uVar11;
  uint *puVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  int iVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  ushort in_stack_00000020;
  uint local_20;
  uint local_1c;
  ushort local_18;
  
  uVar14 = a._12_4_;
  local_20 = a._8_4_;
  puVar9 = (undefined4 *)a.mantissa;
  puVar12 = &local_20;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u64 productHi@[???]
                       Unresolved local var: u64 productLo@[???]
                       Unresolved local var: u80 result@[???] */
  uVar13 = in_stack_00000020 & 0x7fff;
  uVar10 = (ushort)b.mantissa & 0x7fff;
  uVar7 = in_stack_00000020 ^ (ushort)b.mantissa;
  local_18 = uVar7 & 0x8000;
  if (((uVar10 - 0x7fff & 0xfffe) >> 1 < 0x4001) ||
     (iVar22 = 0, (uVar13 - 0x7fff & 0xfffe) >> 1 < 0x4001)) {
                    /* Unresolved local var: u80 aAbs@[???] */
    bVar6 = -1 < (int)uVar14;
    if (uVar14 == 0x80000000) {
      bVar6 = local_20 == 0;
    }
    bVar5 = uVar10 < 0x7fff;
    if ((uVar10 ^ 0x7fff) == 0) {
      bVar5 = bVar6;
    }
    if (!bVar5) {
      local_1c = uVar14 | 0x40000000;
      local_18 = (ushort)b.mantissa;
      puVar12 = &local_20;
      goto LAB_00066720;
    }
    bVar6 = -1 < (int)b._12_4_;
    if (b._12_4_ == -0x80000000) {
      bVar6 = b._8_4_ == 0;
    }
    bVar5 = uVar13 < 0x7fff;
    if ((uVar13 ^ 0x7fff) == 0) {
      bVar5 = bVar6;
    }
    if (!bVar5) {
      local_20 = b._8_4_;
      local_1c = b._12_4_ | 0x40000000;
      puVar12 = &local_20;
      goto LAB_00066720;
    }
    if ((local_20 == 0 && (uVar10 ^ 0x7fff) == 0) && uVar14 == 0x80000000) {
      if ((b._8_4_ == 0 && (in_stack_00000020 & 0x7fff) == 0) && b._12_4_ == 0) {
        puVar12 = &__anon_973093461;
      }
      else {
        local_20 = 0;
        local_1c = 0x80000000;
        local_18 = uVar7 | 0x7fff;
        puVar12 = &local_20;
      }
      goto LAB_00066720;
    }
    if ((b._8_4_ == 0 && (uVar13 ^ 0x7fff) == 0) && b._12_4_ == -0x80000000) {
      if ((local_20 == 0 && ((ushort)b.mantissa & 0x7fff) == 0) && uVar14 == 0) {
        puVar12 = &__anon_973093461;
      }
      else {
        local_20 = 0;
        local_1c = 0x80000000;
        local_18 = uVar7 | 0x7fff;
        puVar12 = &local_20;
      }
      goto LAB_00066720;
    }
    if ((local_20 == 0 && ((ushort)b.mantissa & 0x7fff) == 0) && uVar14 == 0) {
      local_1c = 0;
      local_20 = 0;
      goto LAB_00066720;
    }
    if ((b._8_4_ == 0 && (in_stack_00000020 & 0x7fff) == 0) && b._12_4_ == 0) {
      local_1c = 0;
      local_20 = 0;
      puVar12 = &local_20;
      goto LAB_00066720;
    }
    bVar6 = ((ushort)b.mantissa & 0x7fff) == 0;
    if (uVar10 == 1) {
      bVar6 = -1 < (int)uVar14;
    }
    iVar22 = 0;
    if (bVar6) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      uVar15 = LZCOUNT(local_20) + 0x20;
      if (uVar14 != 0) {
        uVar15 = LZCOUNT(uVar14);
      }
      uVar11 = local_20 << (uVar15 & 0x1f);
      uVar14 = uVar14 << (uVar15 & 0x1f) | (local_20 >> 1) >> ((uVar15 ^ 0x1f) & 0x1f);
      local_20 = uVar11;
      if ((uVar15 & 0x20) != 0) {
        local_20 = 0;
        uVar14 = uVar11;
      }
      iVar22 = 1 - uVar15;
    }
    bVar6 = (in_stack_00000020 & 0x7fff) == 0;
    if (uVar13 == 1) {
      bVar6 = -1 < (int)b._12_4_;
    }
    if (bVar6) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      uVar15 = LZCOUNT(b._8_4_) + 0x20;
      if (b._12_4_ != 0) {
        uVar15 = LZCOUNT(b._12_4_);
      }
      uVar11 = b._8_4_ << (uVar15 & 0x1f);
      iVar22 = (iVar22 - uVar15) + 1;
      b._12_4_ = b._12_4_ << (uVar15 & 0x1f) | ((uint)b._8_4_ >> 1) >> ((uVar15 ^ 0x1f) & 0x1f);
      b._8_4_ = uVar11;
      if ((uVar15 & 0x20) != 0) {
        b._8_4_ = 0;
        b._12_4_ = uVar11;
      }
    }
    else {
    }
  }
  else {
  }
                    /* Unresolved local var: u64 phihi@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 r1@[???] */
  lVar2 = (ulonglong)(uVar14 | 0x80000000) * (ulonglong)(b._12_4_ | 0x80000000);
  lVar3 = (ulonglong)(uVar14 | 0x80000000) * (ulonglong)(uint)b._8_4_;
  lVar4 = (ulonglong)(b._12_4_ | 0x80000000) * (ulonglong)local_20;
  uVar14 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar15 = (uint)((ulonglong)local_20 * (ulonglong)(uint)b._8_4_);
  uVar11 = (uint)((ulonglong)local_20 * (ulonglong)(uint)b._8_4_ >> 0x20);
  uVar19 = uVar14 + (int)lVar2;
  uVar24 = uVar11 + (int)lVar4;
  uVar21 = uVar19 + (int)((ulonglong)lVar3 >> 0x20);
  uVar18 = uVar24 + (int)lVar3;
  iVar22 = uVar13 + uVar10 + iVar22;
  uVar13 = iVar22 - 0x3fff;
  uVar10 = uVar21 + (uint)(uVar24 < uVar11) + (uint)(uVar18 < uVar24);
  uVar14 = (int)((ulonglong)lVar2 >> 0x20) + (uint)(uVar19 < uVar14) + (uint)(uVar21 < uVar19) +
           (uint)(uVar10 < uVar21);
  if ((int)uVar14 < 0) {
    uVar13 = iVar22 - 0x3ffe;
  }
  else {
    uVar19 = uVar15 >> 0x1f;
    uVar15 = uVar15 << 1;
    uVar14 = uVar14 * 2 | uVar10 >> 0x1f;
    uVar11 = uVar18 >> 0x1f;
    uVar18 = uVar18 * 2 | uVar19;
    uVar10 = uVar10 * 2 | uVar11;
  }
  if ((int)uVar13 < 0x7fff) {
    if ((int)uVar13 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar11 = 1 - uVar13;
      if (0x3f < uVar11) {
        local_1c = 0;
        local_20 = 0;
        puVar12 = &local_20;
        goto LAB_00066720;
      }
                    /* Unresolved local var: bool inexact@[???]
                       Unresolved local var: u16 typeWidth@[???] */
      uVar20 = uVar13 - 1;
      uVar25 = uVar18 >> (uVar11 & 0x1f);
      uVar28 = uVar11 & 0x20;
      uVar23 = uVar10 << (uVar20 & 0x1f);
      uVar26 = uVar20 & 0x20;
      uVar16 = uVar15 << (uVar20 & 0x1f);
      uVar21 = uVar10 >> 1;
      uVar24 = uVar14 >> (uVar11 & 0x1f);
      uVar27 = uVar20 & 0x3f ^ 0x1f;
      uVar19 = (uVar18 << 1) << ((uVar11 ^ 0x1f) & 0x1f) | uVar15 >> (uVar11 & 0x1f);
      if (uVar28 != 0) {
        uVar19 = uVar25;
      }
      uVar29 = uVar23;
      if (uVar26 != 0) {
        uVar29 = 0;
      }
      if (uVar28 != 0) {
        uVar25 = 0;
      }
      uVar13 = 0;
      uVar17 = uVar16;
      uVar15 = uVar18 << (uVar20 & 0x1f) | (uVar15 >> 1) >> (uVar27 & 0x1f);
      if (uVar26 != 0) {
        uVar17 = 0;
        uVar15 = uVar16;
      }
      uVar10 = (uVar14 << 1) << ((uVar11 ^ 0x1f) & 0x1f) | uVar10 >> (uVar11 & 0x1f);
      if (uVar28 != 0) {
        uVar10 = uVar24;
      }
      uVar18 = uVar14 << (uVar20 & 0x1f) | uVar21 >> (uVar27 & 0x1f);
      if (uVar26 != 0) {
        uVar18 = uVar23;
      }
      if (uVar28 != 0) {
        uVar24 = 0;
      }
      uVar18 = uVar18 | uVar25;
      uVar15 = uVar29 | uVar19 | (uint)(uVar17 != 0 || uVar15 != 0);
      uVar14 = uVar24 | 0x80000000;
    }
    else {
      uVar13 = uVar13 & 0xffff;
    }
    bVar6 = 0x80000000 < uVar18;
    if ((uVar18 ^ 0x80000000) == 0) {
      bVar6 = uVar15 != 0;
    }
    uVar11 = uVar10 + bVar6;
    uVar15 = (uVar15 == 0 && (uVar18 ^ 0x80000000) == 0) & uVar11;
    local_20 = uVar15 + uVar11;
    uVar18 = uVar14 + (uVar11 < uVar10);
    uVar15 = (uint)(local_20 < uVar15);
    uVar14 = (uint)(uVar18 < uVar14);
    uVar18 = uVar18 + uVar15;
    if (uVar11 < uVar10 == 0) {
      uVar14 = 0;
    }
    if (uVar18 != 0) {
      uVar15 = 0;
    }
    uVar15 = uVar13 + uVar14 + uVar15;
    uVar7 = (ushort)uVar15;
    local_1c = uVar18 | 0x80000000;
    if ((uVar15 & 0xffff) == 0) {
      uVar7 = 0;
      local_1c = uVar18 & 0x7fffffff;
    }
    local_18 = uVar7 | local_18;
    puVar12 = &local_20;
  }
  else {
    local_20 = 0;
    local_1c = 0x80000000;
    local_18 = uVar7 | 0x7fff;
    puVar12 = &local_20;
  }
LAB_00066720:
  uVar8 = puVar12[1];
  uVar1 = *(undefined2 *)(puVar12 + 2);
  *puVar9 = *puVar12;
  puVar9[1] = uVar8;
  *(undefined2 *)(puVar9 + 2) = uVar1;
  return;
}

