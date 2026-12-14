
f64 __extendhfdf2(u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  undefined2 in_register_00000012;
  uint uVar5;
  
                    /* Unresolved local var: u16 a@[DW_OP_reg4(a0)]
                       Unresolved local var: u16 aRep@[DW_OP_reg4(a0)]
                       Unresolved local var: u64 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 result@[???] */
  uVar4 = a & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = uVar4 * 0x400 + 0x3f000000;
    uVar2 = 0;
  }
  else if (uVar4 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar2 = 0;
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
      uVar1 = LZCOUNT(uVar4 << 0x10) + 0x1bU & 0x1f;
      uVar5 = uVar1 + 0x2a;
      uVar3 = uVar4 << (uVar5 & 0x1f);
      uVar2 = uVar3;
      uVar4 = (uVar4 >> 1) >> ((uVar5 & 0x3f ^ 0x1f) & 0x1f);
      if ((uVar5 & 0x20) != 0) {
        uVar2 = 0;
        uVar4 = uVar3;
      }
      uVar4 = uVar4 ^ 0x100000 | (0x3f1 - uVar1) * 0x100000;
    }
  }
  else {
    uVar4 = CONCAT22(in_register_00000012,a) << 10 | 0x7ff00000;
    uVar2 = 0;
  }
  return (f64)CONCAT44(uVar4 | (a & 0x8000) << 0x10,uVar2);
}

