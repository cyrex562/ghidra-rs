
u16 __mulhf3(u16 a,u16 b)

{
  ushort uVar1;
  ushort uVar2;
  ushort uVar3;
  ulonglong uVar4;
  ushort uVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  uint uVar9;
  uint uVar10;
  longlong lVar11;
  
                    /* Unresolved local var: u16 aExponent@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 minNormalRep@[???]
                       Unresolved local var: u16 bExponent@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u16 productHi@[???]
                       Unresolved local var: u16 productLo@[???]
                       Unresolved local var: u16 result@[???] */
  uVar6 = (ulonglong)(a >> 10) & 0x1f;
  uVar8 = (ulonglong)(b >> 10) & 0x1f;
  uVar9 = a & 0x3ff;
  uVar1 = (b ^ a) & 0x8000;
  uVar10 = b & 0x3ff;
  if (((uVar6 - 0x1f & 0xffffffff) < 0xffffffe2) ||
     (lVar11 = 0, (uVar8 - 0x1f & 0xffffffff) < 0xffffffe2)) {
    uVar3 = a & 0x7fff;
    if (0x7c00 < uVar3) {
      return a | 0x200;
    }
    uVar5 = b & 0x7fff;
    if (0x7c00 < uVar5) {
      return b | 0x200;
    }
    uVar2 = b;
    if ((uVar3 == 0x7c00) || (uVar2 = a, uVar5 == 0x7c00)) {
                    /* Unresolved local var: u16 aAbs@[???] */
      uVar3 = 0x7e00;
      if ((uVar2 & 0x7fff) != 0) {
        uVar3 = uVar1 | 0x7c00;
      }
      return uVar3;
    }
    if ((a & 0x7fff) == 0) {
      return uVar1;
    }
    if ((b & 0x7fff) == 0) {
      return uVar1;
    }
    lVar11 = 0;
    if (uVar3 < 0x400) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
      uVar4 = LZCOUNT(uVar9) + 0xbU & 0x1f;
      uVar9 = uVar9 << (int)uVar4;
      lVar11 = 1 - uVar4;
    }
    if (uVar5 < 0x400) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
      uVar4 = LZCOUNT(uVar10) + 0xbU & 0x1f;
      uVar10 = uVar10 << (int)uVar4;
      lVar11 = (lVar11 - uVar4) + 1;
    }
  }
                    /* Unresolved local var: u32 product@[???] */
  uVar4 = (longlong)(int)((uVar10 & 0x7ff) << 5 | 0x8000) * (longlong)(int)(uVar9 & 0xffff | 0x400);
  lVar11 = uVar8 + uVar6 + lVar11;
  uVar9 = (uint)(uVar4 >> 0x10);
  uVar6 = lVar11 - 0xf;
  if ((uVar4 >> 0x10 & 0x400) == 0) {
    uVar9 = (uint)((uVar4 >> 0x10) << 1) | (uint)(uVar4 >> 0xf) & 1;
    uVar4 = uVar4 * 2 & 0xfffffffe;
    iVar7 = (int)uVar6;
  }
  else {
    uVar6 = lVar11 - 0xe;
    iVar7 = (int)uVar6;
  }
  if (0x1e < iVar7) {
    return uVar1 | 0x7c00;
  }
  if ((int)uVar6 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
    if (0xf < (1 - uVar6 & 0xffffffff)) {
      return uVar1;
    }
    uVar10 = (uint)(1 - uVar6);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
    uVar3 = (ushort)((uVar9 & 0xffff) >> (uVar10 & 0x3f));
    uVar9 = (uVar9 << (-uVar10 & 0xf) | ((uint)uVar4 & 0xffff) >> (uVar10 & 0x3f)) & 0xffff |
            (uint)(((uint)uVar4 << (-uVar10 & 0xf) & 0xffff) != 0);
    uVar5 = uVar3 + 1;
    if (0x8000 < uVar9) goto LAB_0006fd18;
  }
  else {
    uVar3 = (ushort)((uVar6 & 0x3fffff) << 10) | (ushort)uVar9 & 0x3ff;
    uVar9 = (uint)(uVar4 & 0xffff);
    uVar5 = uVar3 + 1;
    if (0x8000 < (uVar4 & 0xffff)) goto LAB_0006fd18;
  }
  uVar5 = uVar3;
LAB_0006fd18:
  return (uVar9 == 0x8000 & uVar5) + uVar5 | uVar1;
}

