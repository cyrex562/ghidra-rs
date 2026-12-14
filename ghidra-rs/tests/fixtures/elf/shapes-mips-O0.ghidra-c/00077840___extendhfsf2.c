
f32 __extendhfsf2(u16 a)

{
  uint uVar1;
  undefined2 in_register_00000012;
  
                    /* Unresolved local var: u16 a@[DW_OP_reg4(a0)]
                       Unresolved local var: u16 aRep@[DW_OP_reg4(a0)]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 result@[???] */
  uVar1 = a & 0x7fff;
  if ((uVar1 - 0x400 & 0xffff) < 0x7800) {
    uVar1 = uVar1 * 0x2000 + 0x38000000;
  }
  else if (uVar1 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar1 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar1 = uVar1 << (LZCOUNT(uVar1 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar1 = CONCAT22(in_register_00000012,a) << 0xd | 0x7f800000;
  }
  return (f32)(uVar1 | (a & 0x8000) << 0x10);
}

