
/* WARNING: Unknown calling convention */

f128 __multf3(f128 a,f128 b)

{
  ulong uVar1;
  int iVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  bool bVar13;
  ulong uVar14;
  ulong uVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  ulong uVar19;
  ulong uVar20;
  ulong uVar21;
  ulong uVar22;
  ulong uVar23;
  uint uVar24;
  uint uVar25;
  ulong uVar26;
  ulong uVar27;
  ulong uVar28;
  ulong uVar29;
  ulong uVar30;
  int iVar31;
  ulong uVar32;
  ulong uVar33;
  ulong uVar34;
  ulong uVar35;
  ulong uVar36;
  ulong uVar37;
  ulong local_50;
  ulong uStack_48;
  ulong local_40;
  ulong uStack_38;
  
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
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u128 productSign@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u128 productLo@[???]
                       Unresolved local var: u128 productHi@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u128 result@[???] */
  local_40 = SUB168(a,0);
  uStack_38 = SUB168((undefined1  [16])a >> 0x40,0);
  local_50 = SUB168(b,0);
  uStack_48 = SUB168((undefined1  [16])b >> 0x40,0);
  uVar24 = SUB162((undefined1  [16])a >> 0x70,0) & 0x7fff;
  uVar32 = uStack_38 >> 0x20 & 0xffff;
  uVar25 = SUB162((undefined1  [16])b >> 0x70,0) & 0x7fff;
  uVar27 = uStack_48 & 0xffffffffffff;
  uVar23 = (uStack_48 ^ uStack_38) & 0x8000000000000000;
  uVar26 = uStack_38 & 0xffffffffffff;
  if ((0xffff8001 < uVar24 - 0x7fff) && (0xffff8001 < uVar25 - 0x7fff)) {
    iVar31 = 0;
LAB_010f5b78:
    uVar33 = local_50 << 0xf;
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u128 sum0@[???]
                       Unresolved local var: u128 r0@[???] */
    uVar34 = local_50 >> 0x11 & 0xffffffff;
    uVar17 = local_40 >> 0x20;
    uVar32 = uVar32 | 0x10000;
    local_50 = local_50 >> 0x31;
    uVar16 = uVar27 << 0xf;
    uVar36 = uVar34 * (local_40 & 0xffffffff);
    uVar20 = uVar32 * (uVar33 & 0xffffffff);
    uVar14 = local_50 | uVar16 & 0xffffffff;
    uVar18 = (uVar33 & 0xffffffff) * uVar17;
    uVar28 = uVar27 >> 0x11 & 0xffffffff | 0x80000000;
    uVar15 = (uVar26 & 0xffffffff) * (uVar33 & 0xffffffff);
    uVar27 = uVar18 + uVar36;
    uVar35 = (uVar26 & 0xffffffff) * uVar34;
    uVar22 = uVar28 * (local_40 & 0xffffffff);
    uVar29 = uVar15 + uVar34 * uVar17;
    uVar19 = uVar14 * uVar32;
    uVar37 = (ulong)CARRY8(uVar15,uVar34 * uVar17);
    uVar14 = uVar14 * uVar17;
    uVar15 = uVar20 + uVar35;
    uVar21 = uVar28 * (uVar26 & 0xffffffff);
    uVar35 = (ulong)CARRY8(uVar20,uVar35);
    uVar20 = uVar15 + uVar22;
    if (CARRY8(uVar15,uVar22)) {
      uVar35 = uVar35 + 1;
    }
    uVar15 = uVar20 + uVar14;
    uVar26 = (local_50 | uVar16 & 0xffffffff) * (uVar26 & 0xffffffff);
    if (CARRY8(uVar20,uVar14)) {
      uVar35 = uVar35 + 1;
    }
    uVar14 = uVar19 + uVar21;
    uVar22 = uVar28 * uVar17 + uVar32 * uVar34;
    uVar30 = (local_50 | uVar16 & 0xffffffff) * (local_40 & 0xffffffff);
    uVar16 = uVar22 + uVar26;
    uVar20 = uVar14 << 0x20;
    uVar1 = uVar16 + uVar20;
    uVar33 = (uVar33 & 0xffffffff) * (local_40 & 0xffffffff);
    uVar26 = uVar28 * uVar32 + (ulong)CARRY8(uVar28 * uVar17,uVar32 * uVar34) +
             (ulong)CARRY8(uVar22,uVar26) + (uVar14 >> 0x20 | (ulong)CARRY8(uVar19,uVar21) << 0x20)
             + (ulong)CARRY8(uVar16,uVar20);
    uVar32 = uVar27 >> 0x20 | (ulong)CARRY8(uVar18,uVar36) << 0x20;
    uVar20 = uVar1 + uVar37 + (ulong)CARRY8(uVar29,uVar30);
    if (CARRY8(uVar1,uVar37) || CARRY8(uVar1 + uVar37,(ulong)CARRY8(uVar29,uVar30))) {
      uVar26 = uVar26 + 1;
    }
    uVar16 = uVar29 + uVar30 + uVar32;
    uVar14 = uVar15 << 0x20;
    uVar35 = uVar15 >> 0x20 | uVar35 << 0x20;
    uVar15 = (ulong)CARRY8(uVar29 + uVar30,uVar32);
    uVar27 = uVar27 << 0x20;
    uVar32 = uVar33 + uVar27;
    uVar29 = uVar16 + uVar14 + (ulong)CARRY8(uVar33,uVar27);
    uVar27 = uVar20 + uVar35;
    if (CARRY8(uVar20,uVar35)) {
      uVar26 = uVar26 + 1;
    }
    uVar20 = uVar27 + uVar15 + (ulong)CARRY8(uVar16,uVar14);
    if (CARRY8(uVar27,uVar15) || CARRY8(uVar27 + uVar15,(ulong)CARRY8(uVar16,uVar14))) {
      uVar26 = uVar26 + 1;
    }
    uVar24 = uVar24 + uVar25 + iVar31 + -0x3fff;
    if ((uVar26 >> 0x30 & 1) == 0) {
      uVar26 = uVar20 >> 0x3f | uVar26 << 1;
      uVar20 = uVar29 >> 0x3f | uVar20 * 2;
      uVar29 = uVar32 >> 0x3f | uVar29 * 2;
      uVar32 = uVar32 * 2;
    }
    else {
      uVar24 = uVar24 + 1;
    }
    if (0x7ffe < (int)uVar24) {
      auVar7._8_8_ = 0;
      auVar7._0_8_ = uVar23 | 0x7fff000000000000;
      return (f128)(auVar7 << 0x40);
    }
    uVar25 = uVar24 - 1;
    if ((int)uVar24 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar24 = 1 - uVar24;
      uVar27 = (ulong)uVar24;
      if (0x7f < uVar24) {
        auVar9._8_8_ = 0;
        auVar9._0_8_ = uVar23;
        return (f128)(auVar9 << 0x40);
      }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
      uVar18 = (ulong)(uVar25 & 0x7f);
      uVar19 = uVar20 >> 1;
      uVar16 = uVar29 >> (uVar27 & 0x3f);
      bVar13 = (uVar24 & 0x40) == 0;
      uVar35 = uVar20 >> (uVar27 & 0x3f);
      uVar14 = uVar26 >> (uVar27 & 0x3f);
      uVar21 = uVar20 << (uVar18 & 0x3f);
      uVar17 = uVar32 << (uVar18 & 0x3f);
      uVar15 = uVar16;
      if (bVar13) {
        uVar15 = (uVar29 << 1) << ((ulong)~uVar24 & 0x3f) | uVar32 >> (uVar27 & 0x3f);
      }
      uVar20 = uVar14;
      uVar27 = 0;
      if (bVar13) {
        uVar20 = (uVar26 << 1) << ((ulong)~uVar24 & 0x3f) | uVar35;
        uVar27 = uVar16;
      }
      uVar35 = 0;
      if (bVar13) {
        uVar35 = uVar14;
      }
      bVar13 = (uVar25 & 0x40) == 0;
      uVar16 = uVar17;
      uVar14 = 0;
      if (bVar13) {
        uVar16 = uVar29 << (uVar18 & 0x3f) | (uVar32 >> 1) >> ((ulong)~uVar25 & 0x3f);
        uVar14 = uVar17;
      }
      uVar29 = uVar21;
      if (bVar13) {
        uVar29 = uVar26 << (uVar18 & 0x3f) | uVar19 >> ((ulong)~uVar25 & 0x3f);
      }
      uVar26 = 0;
      if (bVar13) {
        uVar26 = uVar21;
      }
      uVar29 = uVar29 | uVar27;
      uVar32 = uVar26 | uVar15 | (ulong)(uVar14 != 0 || uVar16 != 0);
    }
    else {
      uVar35 = uVar26 & 0xffffffffffff | (ulong)uVar24 << 0x30;
    }
    uVar27 = (ulong)(~uVar29 < 0x8000000000000000 &&
                    !CARRY8(~uVar29 + 0x8000000000000000,(ulong)(uVar32 == 0)));
    uVar26 = uVar20 + uVar27;
    if (CARRY8(uVar20,uVar27)) {
      uVar35 = uVar35 + 1;
    }
    uVar27 = (ulong)((uint)(uVar32 == 0 && uVar29 == 0x8000000000000000) & (uint)uVar26);
    if (CARRY8(uVar27,uVar26)) {
      uVar35 = uVar35 + 1;
    }
    auVar6._8_8_ = uVar35 | uVar23;
    auVar6._0_8_ = uVar27 + uVar26;
    return (f128)auVar6;
  }
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  uVar29 = uStack_38 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar29 || CARRY8(uVar29 + 0x8000ffffffffffff,(ulong)(local_40 != 0))) {
    auVar4._8_8_ = uStack_38 | 0x800000000000;
    auVar4._0_8_ = local_40;
    return (f128)auVar4;
  }
  uVar15 = uStack_48 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar15 || CARRY8(uVar15 + 0x8000ffffffffffff,(ulong)(local_50 != 0))) {
    auVar5._8_8_ = uStack_48 | 0x800000000000;
    auVar5._0_8_ = local_50;
    return (f128)auVar5;
  }
  if (local_40 == 0 && uVar29 == 0x7fff000000000000) {
    if (local_50 != 0 || uVar15 != 0) {
      auVar8._8_8_ = 0;
      auVar8._0_8_ = uVar23 | 0x7fff000000000000;
      return (f128)(auVar8 << 0x40);
    }
  }
  else {
    if (local_50 != 0 || uVar15 != 0x7fff000000000000) {
      if (local_40 == 0 && uVar29 == 0) {
        auVar11._8_8_ = 0;
        auVar11._0_8_ = uVar23;
        return (f128)(auVar11 << 0x40);
      }
      if (local_50 == 0 && uVar15 == 0) {
        auVar12._8_8_ = 0;
        auVar12._0_8_ = uVar23;
        return (f128)(auVar12 << 0x40);
      }
      if (uVar29 >> 0x30 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
        iVar31 = (int)LZCOUNT(uVar26);
        if (uVar26 == 0) {
          iVar31 = (int)LZCOUNT(local_40) + 0x40;
        }
        uVar3 = iVar31 - 0xf;
        uVar29 = uVar26 << ((ulong)uVar3 & 0x3f);
        uVar32 = local_40 << ((ulong)uVar3 & 0x3f);
        bVar13 = (uVar3 & 0x40) == 0;
        uVar26 = uVar32;
        if (bVar13) {
          uVar26 = uVar29 | (local_40 >> 1) >> ((ulong)~uVar3 & 0x3f);
        }
        local_40 = 0;
        if (bVar13) {
          local_40 = uVar32;
        }
        iVar31 = 1 - (uVar3 & 0xff);
        uVar32 = uVar26 >> 0x20;
      }
      else {
        iVar31 = 0;
      }
      if (uVar15 >> 0x30 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
        iVar2 = (int)LZCOUNT(uVar27);
        if (uVar27 == 0) {
          iVar2 = (int)LZCOUNT(local_50) + 0x40;
        }
        uVar20 = local_50 >> 1;
        uVar3 = iVar2 - 0xf;
        uVar15 = local_50 << ((ulong)uVar3 & 0x3f);
        uVar29 = uVar27 << ((ulong)uVar3 & 0x3f);
        bVar13 = (uVar3 & 0x40) == 0;
        local_50 = 0;
        if (bVar13) {
          local_50 = uVar15;
        }
        uVar27 = uVar15;
        if (bVar13) {
          uVar27 = uVar29 | uVar20 >> ((ulong)~uVar3 & 0x3f);
        }
        iVar31 = (iVar31 - (uVar3 & 0xff)) + 1;
      }
      goto LAB_010f5b78;
    }
    if (local_40 != 0 || uVar29 != 0) {
      auVar10._8_8_ = 0;
      auVar10._0_8_ = uVar23 | 0x7fff000000000000;
      return (f128)(auVar10 << 0x40);
    }
  }
  return (f128)(ZEXT816(0x7fff800000000000) << 0x40);
}

