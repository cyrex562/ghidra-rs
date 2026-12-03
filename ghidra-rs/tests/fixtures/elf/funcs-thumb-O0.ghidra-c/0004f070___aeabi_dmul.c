
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

f64 __aeabi_dmul(void)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint in_r0;
  uint in_r1;
  uint uVar3;
  uint in_r2;
  uint in_r3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  int unaff_r8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  bool bVar12;
  f64 in_d0;
  
                    /* Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u64 productSign@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u64 significandMask@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 qnanRep@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 minNormalRep@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u64 productHi@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u64 productLo@[???]
                       Unresolved local var: u64 result@[???] */
  uVar11 = (in_r3 & 0x7fffffff) >> 0x14;
  uVar9 = (in_r1 & 0x7fffffff) >> 0x14;
  uVar6 = uVar9 - 0x7ff;
  bVar12 = 0xfffff801 < uVar6;
  uVar10 = in_r3 & 0xfffff;
  uVar7 = in_r1 & 0xfffff;
  if (bVar12) {
    uVar6 = uVar11 - 0x7ff;
    unaff_r8 = 0;
  }
  if (!bVar12 || uVar6 < 0xfffff802) {
                    /* Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 bAbs@[???] */
    uVar6 = in_r1 & 0x7fffffff;
    if (0x7ff00000 < uVar6 || uVar6 + 0x80100000 < (uint)(in_r0 != 0)) {
      return in_d0;
    }
    uVar3 = in_r3 & 0x7fffffff;
    if (0x7ff00000 < uVar3 || uVar3 + 0x80100000 < (uint)(in_r2 != 0)) {
      return in_d0;
    }
    if (in_r0 == 0 && uVar6 == 0x7ff00000) {
      if (in_r2 == 0 && uVar3 == 0) {
        return in_d0;
      }
      return in_d0;
    }
    if (in_r2 == 0 && uVar3 == 0x7ff00000) {
      if (in_r0 == 0 && uVar6 == 0) {
        return in_d0;
      }
      return in_d0;
    }
    bVar12 = in_r0 == 0 && uVar6 == 0;
    if (in_r0 != 0 || uVar6 != 0) {
      bVar12 = in_r2 == 0 && uVar3 == 0;
    }
    if (bVar12) {
      return in_d0;
    }
    unaff_r8 = 0;
    if (uVar6 < 0x100000) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar4 = LZCOUNT(in_r0) + 0x20;
      if (uVar7 != 0) {
        iVar4 = LZCOUNT(uVar7);
      }
      uVar6 = iVar4 + 0x75U & 0x7f;
      unaff_r8 = 1 - uVar6;
      uVar7 = in_r0 >> (0x20 - uVar6 & 0xff) | uVar7 << uVar6;
      uVar5 = uVar6 - 0x20;
      if (-1 < (int)uVar5) {
        uVar7 = in_r0 << (uVar5 & 0xff);
      }
      in_r0 = in_r0 << uVar6;
      if (-1 < (int)uVar5) {
        in_r0 = 0;
      }
    }
    if (uVar3 < 0x100000) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
      iVar4 = LZCOUNT(in_r2) + 0x20;
      if (uVar10 != 0) {
        iVar4 = LZCOUNT(uVar10);
      }
      uVar6 = iVar4 + 0x75U & 0x7f;
      uVar10 = in_r2 >> (0x20 - uVar6 & 0xff) | uVar10 << uVar6;
      uVar3 = uVar6 - 0x20;
      if (-1 < (int)uVar3) {
        uVar10 = in_r2 << (uVar3 & 0xff);
      }
      in_r2 = in_r2 << uVar6;
      if (-1 < (int)uVar3) {
        in_r2 = 0;
      }
      unaff_r8 = (unaff_r8 - uVar6) + 1;
    }
  }
                    /* Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 r1@[???] */
  uVar6 = uVar10 << 0xb | in_r2 >> 0x15 | 0x80000000;
  uVar1 = (ulonglong)(in_r2 << 0xb) * (ulonglong)(uVar7 | 0x100000);
  uVar3 = (uint)((ulonglong)in_r0 * (ulonglong)(in_r2 << 0xb) >> 0x20);
  uVar2 = (ulonglong)in_r0 * (ulonglong)uVar6;
  uVar10 = (uint)uVar2;
  iVar8 = uVar9 + uVar11 + unaff_r8;
  iVar4 = iVar8 + -0x3ff;
  if (((ulonglong)uVar6 * (ulonglong)(uVar7 | 0x100000) + (uVar1 >> 0x20) + (uVar2 >> 0x20) +
       (ulonglong)((uint)CARRY4(uVar10,uVar3) + (uint)CARRY4(uVar10 + uVar3,(uint)uVar1)) &
      0x10000000000000) != 0) {
    iVar4 = iVar8 + -0x3fe;
  }
  if (0x7fe < iVar4) {
    return in_d0;
  }
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((iVar4 < 1) && (0x3f < 1U - iVar4)) {
    return in_d0;
  }
  return in_d0;
}

