
f16 ldexp__func_87(f16 x,i32 n)

{
  uint uVar1;
  undefined6 in_register_00000018;
  f16 fVar4;
  uint uVar3;
  ulonglong uVar2;
  undefined4 in_register_00000020;
  int iVar5;
  ulonglong uVar6;
  int iVar7;
  int iVar8;
  
                    /* Unresolved local var: u16 repr@[???]
                       Unresolved local var: u16 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar2 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg3(r3)]
                       Unresolved local var: i16 bInt@[DW_OP_reg3(r3)] */
  if ((0x7c00 < (ushort)ABS(x)) || (((ushort)x & 0x7c00) == 0x7c00)) {
LAB_00067358:
    return (f16)uVar2;
  }
  uVar6 = (uVar2 & 0xffffffff) >> 10 & 0x1f;
  if (uVar6 == 0) {
    uVar6 = 5 - (LZCOUNT((uint)((uVar2 & 0xffffffff) << 1) & 0xfffe) - 0x10U & 0xffff);
  }
  iVar7 = (int)uVar6;
  fVar4 = (f16)((ulonglong)(ushort)x & 0x8000);
  uVar3 = (uint)uVar2;
  if (n < 0) {
    if (n <= -iVar7) {
                    /* Unresolved local var: u4 shift@[???]
                       Unresolved local var: bool exact_tie@[???]
                       Unresolved local var: u16 result@[???] */
      if (n < -10 - iVar7) {
        return fVar4;
      }
      iVar5 = 1 - (n + iVar7);
      iVar8 = -n;
      if (iVar5 <= -n) {
        iVar8 = iVar5;
      }
      uVar1 = iVar8 - 1U & 0xf;
      return (f16)((ushort)(((ulonglong)(((uint)(0 < iVar7) << 10 | uVar3 & 0x3ff) >> uVar1) + 1 &
                            0xffffffff) >> 1) &
                   ~(ushort)(0x20U - (int)LZCOUNT((uVar3 | 0x10000) - 1 & ~(uVar3 | 0x10000)) ==
                            uVar1) | (ushort)fVar4);
    }
  }
  else {
    if (0x1e - iVar7 < n) {
      uVar2 = (ulonglong)(ushort)x & 0x8000 | 0x7c00;
      goto LAB_00067358;
    }
    uVar6 = uVar6 + CONCAT44(in_register_00000020,n);
    if ((longlong)uVar6 < 1) {
      return (f16)((ushort)(uVar3 << (n & 0x3fU)) | (ushort)fVar4);
    }
    if (iVar7 < 1) {
                    /* Unresolved local var: u16 result@[???] */
      return (f16)((ushort)((uVar6 & 0xffffffff) << 10) |
                   (ushort)(uVar3 << (1U - iVar7 & 0x3f)) & 0x3ff | (ushort)fVar4);
    }
  }
  return (f16)((short)n * 0x400 + (short)x);
}

