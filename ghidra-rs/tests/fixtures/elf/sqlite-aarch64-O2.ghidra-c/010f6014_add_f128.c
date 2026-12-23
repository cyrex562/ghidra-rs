
/* WARNING: Unknown calling convention */

f128 add_f128(f128 a,f128 b)

{
  int iVar1;
  uint uVar2;
  ulong uVar3;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  bool bVar9;
  ulong uVar10;
  int iVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  ulong uVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  ulong uVar19;
  uint uVar20;
  ulong local_30;
  ulong uStack_28;
  ulong local_20;
  ulong uStack_18;
  
  local_20 = SUB168(a,0);
  uStack_18 = SUB168((undefined1  [16])a >> 0x40,0);
  local_30 = SUB168(b,0);
  uStack_28 = SUB168((undefined1  [16])b >> 0x40,0);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bRep@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u128 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u128 roundGuardSticky@[???]
                       Unresolved local var: u128 result@[???] */
  uVar12 = uStack_18 & 0x7fffffffffffffff;
  uVar14 = uStack_28 & 0x7fffffffffffffff;
  if ((uVar12 + 0x8001000000000000 < 0x8001000000000001 &&
       !CARRY8(uVar12 - 1,(ulong)(local_20 != 0))) ||
     (uVar14 + 0x8001000000000000 < 0x8001000000000001 && !CARRY8(uVar14 - 1,(ulong)(local_30 != 0))
     )) {
    if (0x7fff000000000000 < uVar12 || CARRY8(uVar12 + 0x8000ffffffffffff,(ulong)(local_20 != 0))) {
      auVar4._8_8_ = uStack_18 | 0x800000000000;
      auVar4._0_8_ = local_20;
      return (f128)auVar4;
    }
    if (0x7fff000000000000 < uVar14 || CARRY8(uVar14 + 0x8000ffffffffffff,(ulong)(local_30 != 0))) {
      auVar5._8_8_ = uStack_28 | 0x800000000000;
      auVar5._0_8_ = local_30;
      return (f128)auVar5;
    }
    if (local_20 == 0 && uVar12 == 0x7fff000000000000) {
      if (local_30 == local_20 && (uStack_28 ^ uStack_18) == 0x8000000000000000) {
        a = (f128)(ZEXT816(0x7fff800000000000) << 0x40);
      }
      return (f128)(undefined1  [16])a;
    }
    if (local_30 == 0 && uVar14 == 0x7fff000000000000) {
      return (f128)(undefined1  [16])b;
    }
    if (local_20 == 0 && uVar12 == 0) {
      if (local_30 == 0 && uVar14 == 0) {
        return (f128)((undefined1  [16])b & (undefined1  [16])a);
      }
      return (f128)(undefined1  [16])b;
    }
    if (local_30 == 0 && uVar14 == 0) {
      return (f128)(undefined1  [16])a;
    }
  }
  uVar14 = ~uVar14;
  bVar9 = CARRY8(uVar12 + uVar14,(ulong)(local_30 <= local_20));
  uVar15 = uStack_28;
  if (CARRY8(uVar12,uVar14) || bVar9) {
    uVar15 = uStack_18;
    a = b;
  }
  uVar16 = SUB168(a,0);
  uVar13 = uVar15 >> 0x30 & 0x7fff;
  uVar20 = SUB162(a,0xe) & 0x7fff;
  if (CARRY8(uVar12,uVar14) || bVar9) {
    local_30 = local_20;
  }
  uVar14 = uVar15 & 0xffffffffffff;
  if ((int)uVar13 == 0) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    iVar11 = (int)LZCOUNT(uVar14);
    if (uVar14 == 0) {
      iVar11 = (int)LZCOUNT(local_30) + 0x40;
    }
    uVar19 = local_30 >> 1;
    uVar2 = iVar11 - 0xf;
    uVar12 = local_30 << ((ulong)uVar2 & 0x3f);
    uVar18 = uVar14 << ((ulong)uVar2 & 0x3f);
    bVar9 = (uVar2 & 0x40) == 0;
    local_30 = 0;
    if (bVar9) {
      local_30 = uVar12;
    }
    uVar13 = (ulong)(1 - (uVar2 & 0xff));
    uVar14 = uVar12;
    if (bVar9) {
      uVar14 = uVar18 | uVar19 >> ((ulong)~uVar2 & 0x3f);
    }
  }
  uVar12 = SUB168(a,8) & 0xffffffffffff;
  if ((SUB162(a,0xe) & 0x7fff) == 0) {
    uVar18 = SUB168(a,8) & 0xffffffffffff;
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
    iVar11 = (int)LZCOUNT(uVar18);
    if (uVar18 == 0) {
      iVar11 = (int)LZCOUNT(uVar16) + 0x40;
    }
    uVar19 = uVar16 >> 1;
    uVar2 = iVar11 - 0xf;
    uVar12 = uVar16 << ((ulong)uVar2 & 0x3f);
    bVar9 = (uVar2 & 0x40) == 0;
    uVar16 = 0;
    if (bVar9) {
      uVar16 = uVar12;
    }
    uVar20 = 1 - (uVar2 & 0xff);
    if (bVar9) {
      uVar12 = uVar18 << ((ulong)uVar2 & 0x3f) | uVar19 >> ((ulong)~uVar2 & 0x3f);
    }
  }
  uVar18 = local_30 >> 0x3d | uVar14 << 3;
  uVar19 = uVar16 << 3;
  iVar11 = (int)uVar13;
  uVar20 = iVar11 - uVar20;
  uVar14 = uVar16 >> 0x3d | uVar12 << 3 | 0x8000000000000;
  if (uVar20 == 0) {
LAB_010f610c:
    if (-1 < (long)(uStack_28 ^ uStack_18)) goto LAB_010f611c;
LAB_010f6250:
    uVar18 = uVar18 | 0x8000000000000;
    local_30 = local_30 * 8;
    uVar12 = local_30 - uVar19;
    uVar16 = uVar18 - (uVar14 + (local_30 < uVar19));
    if (uVar18 == uVar14 && local_30 == uVar19) {
      return (f128)ZEXT816(0);
    }
    if ((uVar16 & 0xfff8000000000000) == 0) {
                    /* Unresolved local var: i32 shift@[???] */
      iVar1 = (int)LZCOUNT(uVar16);
      if (uVar16 == 0) {
        iVar1 = (int)LZCOUNT(uVar12) + 0x40;
      }
      uVar19 = uVar12 >> 1;
      uVar20 = iVar1 - 0xc;
      uVar18 = uVar12 << ((ulong)uVar20 & 0x3f);
      uVar14 = uVar16 << ((ulong)uVar20 & 0x3f);
      bVar9 = (uVar20 & 0x40) == 0;
      uVar13 = (ulong)(iVar11 - uVar20);
      uVar12 = 0;
      if (bVar9) {
        uVar12 = uVar18;
      }
      uVar16 = uVar18;
      if (bVar9) {
        uVar16 = uVar14 | uVar19 >> ((ulong)~uVar20 & 0x3f);
      }
      goto LAB_010f6334;
    }
  }
  else {
    if (uVar20 < 0x80) {
                    /* Unresolved local var: u128 sticky@[???] */
      uVar17 = (ulong)(-uVar20 & 0x7f);
      uVar10 = uVar19 << (uVar17 & 0x3f);
      uVar12 = uVar10;
      uVar3 = 0;
      if ((-uVar20 & 0x40) == 0) {
        uVar12 = uVar14 << (uVar17 & 0x3f) |
                 ((uVar16 & 0x1fffffffffffffff) << 2) >> ((ulong)(uVar20 - 1) & 0x3f);
        uVar3 = uVar10;
      }
      uVar10 = uVar14 >> ((ulong)uVar20 & 0x3f);
      bVar9 = (uVar20 & 0x40) == 0;
      uVar16 = uVar10;
      if (bVar9) {
        uVar16 = (uVar14 << 1) << ((ulong)~uVar20 & 0x3f) | uVar19 >> ((ulong)uVar20 & 0x3f);
      }
      uVar14 = 0;
      if (bVar9) {
        uVar14 = uVar10;
      }
      uVar19 = uVar16 | (uVar3 != 0 || uVar12 != 0);
      goto LAB_010f610c;
    }
    uVar14 = 0;
    uVar19 = 1;
    if ((long)(uStack_28 ^ uStack_18) < 0) goto LAB_010f6250;
LAB_010f611c:
    uVar12 = uVar19 + local_30 * 8;
    uVar16 = uVar14 + (uVar18 | 0x8000000000000) + (ulong)CARRY8(uVar19,local_30 * 8);
    if ((uVar16 >> 0x34 & 1) != 0) {
                    /* Unresolved local var: u128 sticky@[???] */
      uVar14 = uVar16 << 0x3f;
      uVar16 = uVar16 >> 1;
      uVar13 = (ulong)(iVar11 + 1);
      uVar12 = uVar12 >> 1 | uVar14 | uVar19 & 1;
    }
  }
  if (0x7ffe < (int)uVar13) {
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar15 & 0x8000000000000000 | 0x7fff000000000000;
    return (f128)(auVar8 << 0x40);
  }
LAB_010f6334:
  iVar11 = (int)uVar13;
  if (0 < iVar11) {
    uVar18 = uVar12 >> 3 | uVar16 << 0x3d;
    uVar19 = (ulong)(4 < (uVar12 & 7));
    uVar14 = uVar18 + uVar19;
    uVar15 = uVar16 >> 3 & 0xffffffffffff | uVar13 << 0x30 | uVar15 & 0x8000000000000000;
    uVar12 = (ulong)((uint)((uVar12 & 7) == 4) & (uint)uVar14);
    if (CARRY8(uVar18,uVar19)) {
      uVar15 = uVar15 + 1;
    }
    if (CARRY8(uVar12,uVar14)) {
      uVar15 = uVar15 + 1;
    }
    auVar7._8_8_ = uVar15;
    auVar7._0_8_ = uVar12 + uVar14;
    return (f128)auVar7;
  }
  uVar20 = 4 - iVar11;
  uVar13 = uVar16 >> ((ulong)uVar20 & 0x3f);
  bVar9 = (uVar20 & 0x40) == 0;
  uVar14 = 0;
  if (bVar9) {
    uVar14 = uVar13;
  }
  if (bVar9) {
    uVar13 = (uVar16 << 1) << ((ulong)(iVar11 - 5) & 0x3f) | uVar12 >> ((ulong)uVar20 & 0x3f);
  }
  auVar6._8_8_ = uVar14 | uVar15 & 0x8000000000000000;
  auVar6._0_8_ = uVar13;
  return (f128)auVar6;
}

