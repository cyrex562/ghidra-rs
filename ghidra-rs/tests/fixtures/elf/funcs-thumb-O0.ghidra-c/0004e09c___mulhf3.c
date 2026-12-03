
f16 __mulhf3(f16 a,f16 b)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  f16 fVar7;
  f16 fVar8;
  uint uVar9;
  uint unaff_r7;
  float fVar10;
  int unaff_lr;
  bool bVar11;
  undefined2 in_register_00000302;
  undefined2 in_register_00000306;
  
                    /* Unresolved local var: u16 bExponent@[???]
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
                       Unresolved local var: u16 aExponent@[???]
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u16 productHi@[???]
                       Unresolved local var: u16 productLo@[???]
                       Unresolved local var: u16 result@[???] */
  uVar3 = ((ushort)b & 0x7fff) >> 10;
  uVar1 = ((ushort)a & 0x7fff) >> 10;
  uVar9 = uVar1 - 0x1f;
  bVar11 = 0xffffffe1 < uVar9;
  fVar10 = (float)((CONCAT22(in_register_00000306,b) ^ CONCAT22(in_register_00000302,a)) &
                  0xffff8000);
  if (bVar11) {
    uVar9 = uVar3 - 0x1f;
  }
  uVar6 = (ushort)b & 0x3ff;
  uVar5 = (ushort)a & 0x3ff;
  if (bVar11) {
    unaff_lr = 0;
    unaff_r7 = 0xffe2;
    uVar9 = uVar9 & 0xffff;
  }
  if (!bVar11 || uVar9 < unaff_r7) {
                    /* Unresolved local var: u16 aAbs@[???] */
    fVar8 = ABS(a);
    if (0x7c00 < (ushort)fVar8) {
      return (f16)(float)(CONCAT22(in_register_00000302,a) | 0x200);
    }
    fVar7 = ABS(b);
    if (0x7c00 < (ushort)fVar7) {
      return (f16)(float)(CONCAT22(in_register_00000306,b) | 0x200);
    }
    if (fVar8 == FLOAT_UNKNOWN) {
      if (ABS(b) == FLOAT_UNKNOWN) {
        return (f16)DAT_0004e278;
      }
      goto LAB_0004e208;
    }
    if (fVar7 == FLOAT_UNKNOWN) {
      if (ABS(a) == FLOAT_UNKNOWN) {
        return (f16)DAT_0004e278;
      }
      goto LAB_0004e208;
    }
    if (ABS(a) == FLOAT_UNKNOWN || ABS(b) == FLOAT_UNKNOWN) goto LAB_0004e220;
    unaff_lr = 0;
    if ((ushort)fVar8 < 0x400) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
      uVar9 = LZCOUNT(uVar5) + 0xbU & 0x1f;
      unaff_lr = 1 - uVar9;
      uVar5 = uVar5 << uVar9;
    }
    if ((ushort)fVar7 < 0x400) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
      uVar9 = LZCOUNT(uVar6) + 0xbU & 0x1f;
      uVar6 = uVar6 << uVar9;
      unaff_lr = (unaff_lr - uVar9) + 1;
    }
  }
                    /* Unresolved local var: u32 product@[???] */
  iVar2 = uVar3 + uVar1 + unaff_lr;
  iVar4 = iVar2 + -0xf;
  uVar9 = ((uVar6 & 0x7ff) << 5 | 0x8000) * (uVar5 & 0xffff | 0x400);
  uVar1 = uVar9 >> 0x10;
  if ((uVar9 >> 0x10 & 0x400) == 0) {
    uVar3 = uVar9 & 0xffff;
    uVar9 = uVar9 * 2;
    uVar1 = uVar3 >> 0xf | uVar1 << 1;
  }
  else {
    iVar4 = iVar2 + -0xe;
  }
  if (iVar4 < 0x1f) {
    if (iVar4 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar3 = 1 - iVar4;
      if (0xf < uVar3) {
LAB_0004e220:
        return (f16)fVar10;
      }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
      uVar9 = uVar1 << (-uVar3 & 0xf) | (uVar9 & 0xffff) >> (uVar3 & 0xff) |
              (uint)((uVar9 << (-uVar3 & 0xf) & 0xffff) != 0);
      uVar1 = (uVar1 & 0xffff) >> (uVar3 & 0xff);
    }
    else {
      uVar1 = uVar1 & 0x3ff | iVar4 << 10;
    }
    if (0x8000 < (uVar9 & 0xffff)) {
      uVar1 = uVar1 + 1;
    }
    if ((uVar9 & 0xffff) == 0x8000) {
      uVar1 = uVar1 + (uVar1 & 1);
    }
    return (f16)(float)(uVar1 | (uint)fVar10);
  }
LAB_0004e208:
  return (f16)(float)((uint)fVar10 | 0x7c00);
}

