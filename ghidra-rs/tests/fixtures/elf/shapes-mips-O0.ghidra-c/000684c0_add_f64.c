
f64 add_f64(f64 a,f64 b)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  f64 in_f0_1;
  f64 in_f2_3;
  
  uVar9 = (uint)((ulonglong)in_f0_1 >> 0x20);
  uVar8 = SUB84(in_f0_1,0);
  uVar10 = (uint)((ulonglong)in_f2_3 >> 0x20);
  uVar7 = SUB84(in_f2_3,0);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bRep@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u64 resultSign@[???]
                       Unresolved local var: u64 roundGuardSticky@[???]
                       Unresolved local var: u64 result@[???] */
  uVar11 = uVar9 & 0x7fffffff;
  bVar2 = uVar11 + 0x80100000 >> 0x14 < 0x801;
  if (((ulonglong)in_f0_1 & 0x7fffffff00000000) == 0) {
    bVar2 = uVar8 == 0;
  }
  uVar1 = uVar10 & 0x7fffffff;
  if (bVar2) {
LAB_00068570:
    bVar2 = uVar11 >> 0x14 < 0x7ff;
    if (uVar11 == 0x7ff00000) {
      bVar2 = uVar8 == 0;
    }
    if (!bVar2) {
      return (f64)((ulonglong)in_f0_1 | 0x8000000000000);
    }
    bVar2 = uVar1 >> 0x14 < 0x7ff;
    if (uVar1 == 0x7ff00000) {
      bVar2 = uVar7 == 0;
    }
    if (!bVar2) {
      return (f64)((ulonglong)in_f2_3 | 0x8000000000000);
    }
    if (uVar8 == 0 && uVar11 == 0x7ff00000) {
      if (uVar7 == uVar8 && (uVar10 ^ uVar9) == 0x80000000) {
        in_f0_1 = NAN;
      }
      return in_f0_1;
    }
    if (uVar7 == 0 && uVar1 == 0x7ff00000) {
      return in_f2_3;
    }
    if (uVar8 == 0 && ((ulonglong)in_f0_1 & 0x7fffffff00000000) == 0) {
      if (uVar7 == 0 && ((ulonglong)in_f2_3 & 0x7fffffff00000000) == 0) {
        return (f64)CONCAT44(uVar10 & uVar9,uVar7 & uVar8);
      }
      return in_f2_3;
    }
    if (uVar7 == 0 && ((ulonglong)in_f2_3 & 0x7fffffff00000000) == 0) {
      return in_f0_1;
    }
  }
  else {
    bVar2 = uVar1 + 0x80100000 >> 0x14 < 0x801;
    if (uVar1 + 0x80100000 == 0x80100000) {
      bVar2 = uVar7 == 0;
    }
    if (bVar2) goto LAB_00068570;
  }
  bVar2 = uVar11 < uVar1;
  if (uVar1 == uVar11) {
    bVar2 = uVar8 < uVar7;
  }
  uVar6 = uVar8;
  uVar11 = uVar10;
  uVar1 = uVar9;
  if (bVar2) {
    uVar6 = uVar7;
    uVar11 = uVar9;
    uVar1 = uVar10;
  }
  uVar12 = uVar1 & 0xfffff;
  uVar3 = (uVar1 & 0x7fffffff) >> 0x14;
  uVar4 = (uVar11 & 0x7fffffff) >> 0x14;
  if (uVar3 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    iVar14 = LZCOUNT(uVar6) + 0x20;
    if (uVar12 != 0) {
      iVar14 = LZCOUNT(uVar12);
    }
    uVar3 = iVar14 + 0x75;
    uVar5 = uVar6 << (uVar3 & 0x1f);
    uVar15 = uVar6 >> 1;
    uVar6 = uVar5;
    if ((uVar3 & 0x20) != 0) {
      uVar6 = 0;
    }
    uVar12 = uVar12 << (uVar3 & 0x1f) | uVar15 >> ((uVar3 & 0x7f ^ 0x1f) & 0x1f);
    if ((uVar3 & 0x20) != 0) {
      uVar12 = uVar5;
    }
    uVar3 = 1 - (uVar3 & 0x7f);
    if (bVar2) {
      uVar7 = uVar8;
    }
    if (uVar4 == 0) goto LAB_0006862c;
LAB_00068568:
    uVar11 = uVar11 & 0xfffff;
  }
  else {
    if (bVar2) {
      uVar7 = uVar8;
    }
    if (uVar4 != 0) goto LAB_00068568;
LAB_0006862c:
    uVar11 = uVar11 & 0xfffff;
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    iVar14 = LZCOUNT(uVar7) + 0x20;
    if (uVar11 != 0) {
      iVar14 = LZCOUNT(uVar11);
    }
    uVar8 = iVar14 + 0x75;
    uVar5 = uVar7 << (uVar8 & 0x1f);
    uVar4 = uVar7 >> 1;
    uVar7 = uVar5;
    if ((uVar8 & 0x20) != 0) {
      uVar7 = 0;
    }
    uVar11 = uVar11 << (uVar8 & 0x1f) | uVar4 >> ((uVar8 & 0x7f ^ 0x1f) & 0x1f);
    if ((uVar8 & 0x20) != 0) {
      uVar11 = uVar5;
    }
    uVar4 = 1 - (uVar8 & 0x7f);
  }
  uVar12 = uVar12 << 3 | uVar6 >> 0x1d;
  uVar8 = uVar7 << 3;
  uVar11 = uVar11 << 3 | uVar7 >> 0x1d | 0x800000;
  if (uVar3 != uVar4) {
    uVar4 = uVar3 - uVar4;
    if (uVar4 < 0x40) {
                    /* Unresolved local var: u64 sticky@[???] */
      uVar5 = -uVar4;
      uVar13 = uVar8 << (uVar5 & 0x1f);
      uVar15 = uVar13;
      if ((uVar5 & 0x20) != 0) {
        uVar15 = 0;
      }
      uVar7 = uVar11 << (uVar5 & 0x1f) |
              ((uVar7 & 0x1fffffff) << 2) >> ((uVar5 & 0x3f ^ 0x1f) & 0x1f);
      if ((uVar5 & 0x20) != 0) {
        uVar7 = uVar13;
      }
      iVar14 = uVar11 << 1;
      uVar5 = uVar11 >> (uVar4 & 0x1f);
      uVar11 = uVar5;
      uVar8 = iVar14 << ((uVar4 ^ 0x1f) & 0x1f) | uVar8 >> (uVar4 & 0x1f);
      if ((uVar4 & 0x20) != 0) {
        uVar11 = 0;
        uVar8 = uVar5;
      }
      uVar8 = uVar8 | (uVar15 != 0 || uVar7 != 0);
    }
    else {
      uVar11 = 0;
      uVar8 = 1;
    }
  }
  if ((int)(uVar10 ^ uVar9) < 0) {
    uVar12 = uVar12 | 0x800000;
    uVar6 = uVar6 * 8;
    if (uVar6 == uVar8 && uVar12 == uVar11) {
      return 0.0;
    }
    uVar11 = (uVar12 - uVar11) - (uint)(uVar6 < uVar8);
    uVar6 = uVar6 - uVar8;
    if (uVar11 >> 0x17 == 0) {
                    /* Unresolved local var: i32 shift@[???] */
      iVar14 = LZCOUNT(uVar6) + 0x20;
      if (uVar11 != 0) {
        iVar14 = LZCOUNT(uVar11);
      }
      uVar7 = iVar14 - 8;
      uVar8 = uVar6 << (uVar7 & 0x1f);
      uVar3 = uVar3 - uVar7;
      uVar11 = uVar11 << (uVar7 & 0x1f) | (uVar6 >> 1) >> ((uVar7 ^ 0x1f) & 0x1f);
      uVar6 = uVar8;
      if ((uVar7 & 0x20) != 0) {
        uVar6 = 0;
        uVar11 = uVar8;
      }
      goto LAB_0006889c;
    }
  }
  else {
    uVar6 = uVar8 + uVar6 * 8;
    uVar11 = uVar11 + (uVar12 | 0x800000) + (uint)(uVar6 < uVar8);
    if ((uVar11 & 0x1000000) != 0) {
                    /* Unresolved local var: u64 sticky@[???] */
      uVar7 = uVar11 * -0x80000000;
      uVar3 = uVar3 + 1;
      uVar11 = uVar11 >> 1;
      uVar6 = uVar6 >> 1 | uVar7 | uVar8 & 1;
    }
  }
  if (0x7fe < (int)uVar3) {
    return (f64)((ulonglong)(uVar1 & 0x80000000 | 0x7ff00000) << 0x20);
  }
LAB_0006889c:
  if (0 < (int)uVar3) {
    uVar8 = uVar6 >> 3 | uVar11 << 0x1d;
    uVar10 = uVar8 + (4 < (uVar6 & 7));
    uVar7 = (uVar6 & 7) == 4 & uVar10;
    uVar9 = uVar7 + uVar10;
    return (f64)CONCAT44((uVar11 >> 3 & 0xfffff | uVar3 << 0x14 | uVar1 & 0x80000000) +
                         (uint)(uVar10 < uVar8) + (uint)(uVar9 < uVar7),uVar9);
  }
  uVar3 = 4 - uVar3;
  uVar8 = uVar11 >> (uVar3 & 0x1f);
  uVar7 = uVar8;
  uVar11 = (uVar11 << 1) << ((uVar3 ^ 0x1f) & 0x1f) | uVar6 >> (uVar3 & 0x1f);
  if ((uVar3 & 0x20) != 0) {
    uVar7 = 0;
    uVar11 = uVar8;
  }
  return (f64)CONCAT44(uVar7 | uVar1 & 0x80000000,uVar11);
}

