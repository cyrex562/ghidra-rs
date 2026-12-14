
u16 __mulhf3(u16 a,u16 b)

{
  ushort uVar1;
  u16 uVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  
                    /* Unresolved local var: u16 aExponent@[???]
                       Unresolved local var: u16 aSignificand@[???]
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
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 bExponent@[???]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u16 productHi@[???]
                       Unresolved local var: u16 productLo@[???]
                       Unresolved local var: u16 result@[???] */
  uVar7 = (a & 0x7fff) >> 10;
  uVar4 = b & 0x3ff;
  uVar9 = a & 0x3ff;
  uVar1 = (b ^ a) & 0x8000;
  uVar5 = (b & 0x7fff) >> 10;
  if ((uVar7 - 0x1f < 0xffffffe2) || (iVar10 = 0, (uVar5 - 0x1f & 0xfffe) >> 1 < 0x7ff1)) {
                    /* Unresolved local var: u16 aAbs@[???] */
    uVar3 = a & 0x7fff;
    if (0x7c00 < uVar3) {
      return a | 0x200;
    }
    uVar6 = b & 0x7fff;
    if (0x7c00 < uVar6) {
      return b | 0x200;
    }
    if (uVar3 == 0x7c00) {
      uVar1 = uVar1 | 0x7c00;
      if ((b & 0x7fff) == 0) {
        uVar1 = 0x7e00;
      }
      return uVar1;
    }
    if (uVar6 == 0x7c00) {
      uVar2 = uVar1 | 0x7c00;
      if ((a & 0x7fff) == 0) {
        uVar2 = 0x7e00;
      }
      return uVar2;
    }
    if ((a & 0x7fff) == 0) {
      return uVar1;
    }
    if ((b & 0x7fff) == 0) {
      return uVar1;
    }
    iVar10 = 0;
    if (uVar3 < 0x400) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
      iVar10 = LZCOUNT(uVar9);
      uVar9 = uVar9 << (iVar10 + 0xbU & 0x1f);
      iVar10 = 1 - (iVar10 + 0xbU & 0x1f);
    }
    if (uVar6 < 0x400) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
      iVar8 = LZCOUNT(uVar4);
      uVar4 = uVar4 << (iVar8 + 0xbU & 0x1f);
      iVar10 = (iVar10 - (iVar8 + 0xbU & 0x1f)) + 1;
    }
  }
  iVar10 = uVar5 + uVar7 + iVar10;
                    /* Unresolved local var: u32 product@[???] */
  iVar8 = iVar10 + -0xf;
  uVar7 = ((uVar4 & 0x7ff) << 5 | 0x8000) * (uVar9 & 0xffff | 0x400);
  uVar5 = uVar7 >> 0x10;
  if ((uVar5 & 0x400) == 0) {
    uVar5 = uVar5 << 1 | (uVar7 & 0xffff) >> 0xf;
    uVar7 = uVar7 * 2;
  }
  else {
    iVar8 = iVar10 + -0xe;
  }
  if (iVar8 < 0x1f) {
    if (iVar8 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar4 = 1 - iVar8;
      if (0xf < uVar4) {
        return uVar1;
      }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
      uVar7 = uVar5 << (-uVar4 & 0xf) | (uVar7 & 0xffff) >> (uVar4 & 0x1f) |
              (uint)((uVar7 << (-uVar4 & 0xf) & 0xffff) != 0);
      uVar3 = (ushort)((uVar5 & 0xffff) >> (uVar4 & 0x1f));
    }
    else {
      uVar3 = (ushort)uVar5 & 0x3ff | (ushort)(iVar8 << 10);
    }
    uVar3 = uVar3 + (0x8000 < (uVar7 & 0xffff));
    uVar1 = ((uVar7 & 0xffff) == 0x8000 & uVar3) + uVar3 | uVar1;
  }
  else {
    uVar1 = uVar1 | 0x7c00;
  }
  return uVar1;
}

