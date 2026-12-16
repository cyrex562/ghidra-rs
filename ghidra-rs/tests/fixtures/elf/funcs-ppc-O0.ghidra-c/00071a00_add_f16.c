
f16 add_f16(f16 a,f16 b)

{
  uint uVar1;
  ushort uVar2;
  f16 fVar3;
  uint uVar4;
  f16 fVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  int iVar12;
  ulonglong uVar11;
  
  uVar6 = (ulonglong)(ushort)b;
                    /* Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u16 bRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i32 aExponent@[???]
                       Unresolved local var: i32 bExponent@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: u32 align@[???]
                       Unresolved local var: u16 roundGuardSticky@[???]
                       Unresolved local var: u16 result@[???] */
  fVar5 = ABS(a);
  fVar3 = ABS(b);
  if (((ushort)((short)fVar5 + 0x8400U) < 0x8401) || ((ushort)((short)fVar3 + 0x8400U) < 0x8401)) {
    if (0x7c00 < (ushort)fVar5) {
      return (f16)((ushort)a | 0x200);
    }
    if (0x7c00 < (ushort)fVar3) {
      return (f16)((ushort)b | 0x200);
    }
    if (fVar5 == FLOAT_UNKNOWN) {
      if (((ushort)b ^ (ushort)a) == 0x8000) {
        return FLOAT_UNKNOWN;
      }
      return a;
    }
    if (fVar3 == FLOAT_UNKNOWN) {
      return b;
    }
    if (ABS(a) == FLOAT_UNKNOWN) {
      if (ABS(b) != FLOAT_UNKNOWN) {
        a = FLOAT_UNKNOWN;
      }
      return (f16)((ushort)a & (ushort)b);
    }
    if (ABS(b) == FLOAT_UNKNOWN) {
      return a;
    }
  }
  if ((ushort)fVar5 < (ushort)fVar3) {
    uVar2 = (ushort)b >> 10;
    uVar9 = (ulonglong)((ushort)a >> 10) & 0x1f;
    uVar11 = (ulonglong)(ushort)b & 0x3ff;
    iVar12 = (int)uVar11;
    uVar6 = (ulonglong)(ushort)a;
    fVar5 = b;
    if ((uVar2 & 0x1f) == 0) goto LAB_00071ac0;
LAB_00071a5c:
    uVar8 = (ulonglong)uVar2 & 0x1f;
    uVar6 = uVar6 & 0x3ff;
    iVar12 = (int)uVar6;
  }
  else {
    uVar2 = (ushort)a >> 10;
    uVar9 = (ulonglong)((ushort)b >> 10) & 0x1f;
    uVar11 = (ulonglong)(ushort)a & 0x3ff;
    iVar12 = (int)uVar11;
    fVar5 = a;
    if ((uVar2 & 0x1f) != 0) goto LAB_00071a5c;
LAB_00071ac0:
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
    uVar8 = LZCOUNT(iVar12) + 0xbU & 0x1f;
    uVar11 = (ulonglong)(uint)(iVar12 << (int)uVar8);
    uVar8 = 1 - uVar8;
    uVar6 = uVar6 & 0x3ff;
    iVar12 = (int)uVar6;
  }
  if (uVar9 == 0) {
                    /* Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u5 shift@[???] */
    uVar9 = LZCOUNT(iVar12) + 0xbU & 0x1f;
    uVar6 = (ulonglong)(uint)(iVar12 << (int)uVar9);
    uVar9 = 1 - uVar9;
  }
  uVar6 = (uVar6 & 0x1fffffff) << 3 | 0x2000;
  if ((uVar8 & 0xffffffff) == (uVar9 & 0xffffffff)) {
    uVar10 = uVar6;
  }
  else {
    uVar10 = 1;
    if ((uVar8 - uVar9 & 0xffffffff) < 0x10) {
      uVar4 = (uint)(uVar8 - uVar9);
                    /* Unresolved local var: u16 sticky@[???] */
      uVar1 = (uint)uVar6;
      uVar10 = (ulonglong)((uVar1 & 0xffff) >> (uVar4 & 0x3f)) |
               (ulonglong)((uVar1 << (-uVar4 & 0xf) & 0xffff) != 0);
    }
  }
  uVar2 = (ushort)fVar5 & 0x8000;
  uVar6 = uVar11 << 3 & 0xfffffff8 | 0x2000;
  if ((short)((ushort)b ^ (ushort)a) < 0) {
    if ((uVar11 << 3 & 0xfff8 | 0x2000) == (uVar10 & 0xffff)) {
      return FLOAT_UNKNOWN;
    }
    uVar6 = uVar6 - uVar10;
    if ((uVar6 & 0xffff) < 0x2000) {
                    /* Unresolved local var: i32 shift@[???] */
      lVar7 = LZCOUNT((int)((uVar6 & 0xffffffff) << 0x10)) + -2;
      uVar6 = (ulonglong)(uint)((int)uVar6 << ((uint)lVar7 & 0x3f));
      uVar8 = uVar8 - lVar7;
      goto LAB_00071bc8;
    }
  }
  else {
    uVar6 = uVar10 + uVar6;
    if ((uVar6 & 0x4000) != 0) {
                    /* Unresolved local var: u16 sticky@[???] */
      uVar6 = (uVar6 & 0xffffffff) >> 1 & 0x7fff | uVar10 & 1;
      uVar8 = uVar8 + 1;
    }
  }
  if (0x1e < (int)uVar8) {
    return (f16)(uVar2 | 0x7c00);
  }
LAB_00071bc8:
  if ((int)uVar8 < 1) {
    return (f16)((ushort)(((uint)uVar6 & 0xffff) >> (4U - (int)uVar8 & 0x3f)) | uVar2);
  }
  uVar2 = ((ushort)((uVar8 & 0xffffffff) << 10) | (ushort)((uVar6 & 0xffffffff) >> 3) & 0x3ff |
          uVar2) + (ushort)(4 < (uVar6 & 7));
  return (f16)(((int)(uVar6 & 7) == 4 & uVar2) + uVar2);
}

