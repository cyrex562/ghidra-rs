
f16 add_f16(f16 a,f16 b)

{
  uint uVar1;
  float fVar2;
  float fVar3;
  f16 fVar4;
  float fVar5;
  uint uVar6;
  f16 fVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  undefined2 in_register_00000302;
  undefined2 in_register_00000306;
  
  fVar2 = (float)CONCAT22(in_register_00000306,b);
  fVar3 = (float)CONCAT22(in_register_00000302,a);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 bRep@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u16 roundGuardSticky@[???] */
  fVar7 = ABS(a);
  fVar4 = ABS(b);
  if (((ushort)((short)fVar7 + 0x8400U) < 0x8401) || ((ushort)((short)fVar4 + 0x8400U) < 0x8401)) {
    if (0x7c00 < (ushort)fVar7) {
      fVar2 = (float)((uint)fVar3 | 0x200);
      goto LAB_0004f7f8;
    }
    if (0x7c00 < (ushort)fVar4) {
      fVar2 = (float)((uint)fVar2 | 0x200);
      goto LAB_0004f7f8;
    }
    if (fVar7 == FLOAT_UNKNOWN) {
      if ((((uint)fVar2 ^ (uint)fVar3) & 0xffff) == 0x8000) {
        fVar3 = 4.52003e-41;
      }
      return (f16)fVar3;
    }
    if (fVar4 == FLOAT_UNKNOWN) goto LAB_0004f7f8;
    if (ABS(a) == FLOAT_UNKNOWN) {
      if (ABS(b) == FLOAT_UNKNOWN) {
        fVar2 = (float)((uint)fVar2 & (uint)fVar3);
      }
      goto LAB_0004f7f8;
    }
    if (ABS(b) == FLOAT_UNKNOWN) {
      return (f16)fVar3;
    }
  }
  fVar5 = fVar2;
  if ((ushort)fVar7 < (ushort)fVar4) {
    fVar5 = fVar3;
    fVar3 = fVar2;
  }
  uVar8 = ((uint)fVar5 & 0x7fff) >> 10;
  uVar10 = ((uint)fVar3 & 0x7fff) >> 10;
  uVar11 = (uint)fVar3 & 0x3ff;
  if (uVar10 == 0) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
    uVar1 = LZCOUNT(uVar11) + 0xbU & 0x1f;
    uVar10 = 1 - uVar1;
    uVar11 = uVar11 << uVar1;
  }
  uVar1 = (uint)fVar5 & 0x3ff;
  if (uVar8 == 0) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
    uVar8 = LZCOUNT((uint)fVar5 & 0x3ff) + 0xbU & 0x1f;
    uVar1 = ((uint)fVar5 & 0x3ff) << uVar8;
    uVar8 = 1 - uVar8;
  }
  uVar9 = uVar1 << 3 | 0x2000;
  if (uVar10 == uVar8) {
    uVar6 = uVar9;
  }
  else {
    uVar8 = uVar10 - uVar8;
    uVar6 = 1;
    if (uVar8 < 0x10) {
                    /* Unresolved local var: u16 sticky@[???] */
      uVar6 = (uint)((uVar9 << (-uVar8 & 0xf) & 0xffff) != 0) |
              (uVar1 << 3 & 0xffff | 0x2000) >> (uVar8 & 0xff);
    }
  }
  uVar8 = uVar11 << 3 | 0x2000;
  uVar1 = (uint)fVar3 & 0x8000;
  if ((short)((ushort)b ^ (ushort)a) < 0) {
    if ((uVar11 << 3 & 0xffff | 0x2000) == (uVar6 & 0xffff)) {
      return (f16)DAT_0004f82c;
    }
    uVar8 = uVar8 - uVar6;
    if ((uVar8 & 0xffff) >> 0xd != 0) goto LAB_0004f704;
                    /* Unresolved local var: i32 shift@[???] */
    uVar11 = LZCOUNT(uVar8 * 0x10000) - 2;
    uVar10 = uVar10 - uVar11;
    uVar8 = uVar8 << (uVar11 & 0xff);
  }
  else {
    uVar8 = uVar6 + uVar8;
                    /* Unresolved local var: u16 sticky@[???] */
    if ((uVar8 & 0x4000) != 0) {
      uVar8 = uVar6 & 1 | (uVar8 & 0xffff) >> 1;
      uVar10 = uVar10 + 1;
    }
LAB_0004f704:
    if (0x1e < (int)uVar10) {
      fVar2 = (float)(uVar1 | 0x7c00);
      goto LAB_0004f7f8;
    }
  }
  if ((int)uVar10 < 1) {
    fVar2 = (float)(uVar1 | (uVar8 & 0xffff) >> (4 - uVar10 & 0xff));
  }
  else {
    fVar2 = (float)((uVar8 & 0x1fff) >> 3 | uVar10 << 10 | uVar1);
    if (4 < (uVar8 & 7)) {
      fVar2 = (float)((int)fVar2 + 1);
    }
    if ((uVar8 & 7) == 4) {
      fVar2 = (float)((int)fVar2 + ((uint)fVar2 & 1));
    }
  }
LAB_0004f7f8:
  return (f16)fVar2;
}

