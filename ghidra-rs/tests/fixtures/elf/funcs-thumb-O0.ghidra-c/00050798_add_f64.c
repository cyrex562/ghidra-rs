
/* WARNING: Unknown calling convention */

f64 add_f64(f64 a,f64 b)

{
  bool bVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  
  uVar8 = (uint)((ulonglong)a >> 0x20);
  uVar6 = SUB84(a,0);
  uVar5 = (uint)((ulonglong)b >> 0x20);
  uVar9 = SUB84(b,0);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 bRep@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u64 resultSign@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u64 roundGuardSticky@[???] */
  uVar10 = uVar8 & 0x7fffffff;
  uVar13 = uVar5 & 0x7fffffff;
  if ((uVar10 + 0x80100000 < 0x80100001 && (uVar6 != 0) <= uVar10) ||
     (uVar13 + 0x80100000 < 0x80100001 && (uVar9 != 0) <= uVar13)) {
    if (0x7ff00000 < uVar10 || uVar10 + 0x80100000 < (uint)(uVar6 != 0)) {
      return (f64)(((ulonglong)(uVar8 | 0x80000) << 0x20) + ((ulonglong)a & 0xffffffff));
    }
    if (0x7ff00000 < uVar13 || uVar13 + 0x80100000 < (uint)(uVar9 != 0)) {
      return (f64)(((ulonglong)(uVar5 | 0x80000) << 0x20) + ((ulonglong)b & 0xffffffff));
    }
    if (uVar6 == 0 && uVar10 == 0x7ff00000) {
      if (((ulonglong)a ^ (ulonglong)b) == 0x8000000000000000) {
        a = DAT_00050b20;
      }
      return a;
    }
    if (uVar9 == 0 && uVar13 == 0x7ff00000) {
      return b;
    }
    if (uVar6 == 0 && ((ulonglong)a & 0x7fffffff00000000) == 0) {
      if (uVar9 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
        return (f64)(((ulonglong)b & (ulonglong)a & 0xffffffff00000000) +
                    ((ulonglong)b & (ulonglong)a & 0xffffffff));
      }
      return b;
    }
    if (uVar9 == 0 && ((ulonglong)b & 0x7fffffff00000000) == 0) {
      return a;
    }
  }
  bVar1 = (uint)(uVar9 <= uVar6) <= uVar10 - uVar13;
  uVar12 = uVar5;
  uVar3 = uVar8;
  if (uVar10 <= uVar13 && bVar1) {
    uVar12 = uVar8;
    uVar3 = uVar5;
  }
  uVar14 = (uVar12 & 0x7fffffff) >> 0x14;
  uVar11 = uVar3 & 0xfffff;
  uVar15 = (uVar3 & 0x7fffffff) >> 0x14;
  uVar4 = uVar6;
  if (uVar10 <= uVar13 && bVar1) {
    uVar4 = uVar9;
    uVar9 = uVar6;
  }
  if (uVar15 == 0) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    iVar7 = LZCOUNT(uVar4) + 0x20;
    if (uVar11 != 0) {
      iVar7 = LZCOUNT(uVar11);
    }
    uVar13 = iVar7 + 0x75U & 0x7f;
    uVar15 = 1 - uVar13;
    uVar11 = uVar4 >> (0x20 - uVar13 & 0xff) | uVar11 << uVar13;
    uVar10 = uVar13 - 0x20;
    if (-1 < (int)uVar10) {
      uVar11 = uVar4 << (uVar10 & 0xff);
    }
    uVar4 = uVar4 << uVar13;
    if (-1 < (int)uVar10) {
      uVar4 = 0;
    }
  }
  uVar10 = uVar12 & 0xfffff;
  if (uVar14 == 0) {
    uVar12 = uVar12 & 0xfffff;
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
    iVar7 = LZCOUNT(uVar9) + 0x20;
    if (uVar12 != 0) {
      iVar7 = LZCOUNT(uVar12);
    }
    uVar13 = iVar7 + 0x75U & 0x7f;
    uVar14 = 1 - uVar13;
    uVar10 = uVar9 >> (0x20 - uVar13 & 0xff) | uVar12 << uVar13;
    uVar6 = uVar13 - 0x20;
    if (-1 < (int)uVar6) {
      uVar10 = uVar9 << (uVar6 & 0xff);
    }
    uVar9 = uVar9 << uVar13;
    if (-1 < (int)uVar6) {
      uVar9 = 0;
    }
  }
  uVar13 = uVar9 << 3;
  uVar9 = uVar10 << 3 | uVar9 >> 0x1d | 0x800000;
  if (uVar15 != uVar14) {
    uVar14 = uVar15 - uVar14;
    if (uVar14 < 0x40) {
                    /* Unresolved local var: u64 sticky@[???] */
      uVar12 = -uVar14 & 0x3f;
      uVar6 = uVar12 - 0x20;
      uVar10 = uVar13 >> (0x20 - uVar12 & 0xff) | uVar9 << uVar12;
      if (-1 < (int)uVar6) {
        uVar10 = uVar13 << (uVar6 & 0xff);
      }
      iVar7 = uVar13 << uVar12;
      if (-1 < (int)uVar6) {
        iVar7 = 0;
      }
      uVar13 = uVar13 >> (uVar14 & 0xff) | uVar9 << (0x20 - uVar14 & 0xff);
      uVar6 = uVar14 - 0x20;
      if (-1 < (int)uVar6) {
        uVar13 = uVar9 >> (uVar6 & 0xff);
      }
      uVar9 = uVar9 >> (uVar14 & 0xff);
      uVar13 = uVar13 | (iVar7 != 0 || uVar10 != 0);
      if (-1 < (int)uVar6) {
        uVar9 = 0;
      }
    }
    else {
      uVar9 = 0;
      uVar13 = 1;
    }
  }
  uVar10 = uVar11 << 3 | uVar4 >> 0x1d | 0x800000;
  uVar3 = uVar3 & 0x80000000;
  uVar4 = uVar4 * 8;
  if ((int)(uVar5 ^ uVar8) < 0) {
    uVar8 = uVar4 - uVar13;
    uVar5 = uVar10 - (uVar9 + (uVar4 < uVar13));
    if (uVar4 == uVar13 && uVar10 == uVar9) {
      return 0.0;
    }
    if (uVar5 >> 0x17 == 0) {
                    /* Unresolved local var: i32 shift@[???] */
      iVar7 = LZCOUNT(uVar8) + 0x20;
      if (uVar5 != 0) {
        iVar7 = LZCOUNT(uVar5);
      }
      uVar10 = iVar7 - 8;
      uVar9 = iVar7 - 0x28;
      uVar15 = uVar15 - uVar10;
      uVar5 = uVar8 >> (0x28U - iVar7 & 0xff) | uVar5 << (uVar10 & 0xff);
      if (-1 < (int)uVar9) {
        uVar5 = uVar8 << (uVar9 & 0xff);
      }
      uVar8 = uVar8 << (uVar10 & 0xff);
      if (-1 < (int)uVar9) {
        uVar8 = 0;
      }
      goto LAB_00050a20;
    }
  }
  else {
    uVar8 = uVar13 + uVar4;
    uVar5 = uVar9 + uVar10 + (uint)CARRY4(uVar13,uVar4);
    if ((uVar5 & 0x1000000) != 0) {
      bVar2 = (byte)uVar5;
                    /* Unresolved local var: u64 sticky@[???] */
      uVar5 = uVar5 >> 1;
      uVar15 = uVar15 + 1;
      uVar8 = (uint)(bVar2 & 1) << 0x1f | uVar8 >> 1 | uVar13 & 1;
    }
  }
  if (0x7fe < (int)uVar15) {
    return (f64)((ulonglong)(uVar3 | 0x7ff00000) << 0x20);
  }
LAB_00050a20:
  if ((int)uVar15 < 1) {
    uVar10 = 4 - uVar15;
    uVar9 = uVar8 >> (uVar10 & 0xff) | uVar5 << (0x20 - uVar10 & 0xff);
    uVar8 = -uVar15 - 0x1c;
    if (-1 < (int)uVar8) {
      uVar9 = uVar5 >> (uVar8 & 0xff);
    }
    uVar5 = uVar5 >> (uVar10 & 0xff);
    if (-1 < (int)uVar8) {
      uVar5 = 0;
    }
    return (f64)CONCAT44(uVar5 | uVar3,uVar9);
  }
  uVar3 = (uVar5 & 0x7fffff) >> 3 | uVar15 << 0x14 | uVar3;
  uVar10 = uVar8 >> 3 | uVar5 << 0x1d;
  uVar5 = uVar10 + 1;
  uVar9 = uVar3 + (0xfffffffe < uVar10);
  if ((uVar8 & 7) < 5) {
    uVar5 = uVar10;
    uVar9 = uVar3;
  }
  uVar13 = uVar9 + CARRY4(uVar5,uVar5 & 1);
  uVar10 = uVar5 + (uVar5 & 1);
  if ((uVar8 & 7) != 4) {
    uVar13 = uVar9;
    uVar10 = uVar5;
  }
  return (f64)CONCAT44(uVar13,uVar10);
}

