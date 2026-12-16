
u16 __fminh(u16 x,u16 y)

{
  uint *puVar1;
  
                    /* Unresolved local var: i16 aInt@[???]
                       Unresolved local var: i16 bInt@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if (0x7c00 < (x & 0x7fff)) {
    return y;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg3(r3)]
                       Unresolved local var: i16 bInt@[DW_OP_reg3(r3)] */
  if (0x7c00 < (y & 0x7fff)) {
    return x;
  }
  if ((short)(y ^ x) < 0) {
    if ((short)x < 0) {
      return x;
    }
    return y;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[???]
                       Unresolved local var: i16 bInt@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if ((y & 0x7fff) != 0 || (x & 0x7fff) != 0) {
    if ((short)(y & x) < 0) {
      if ((short)y < (short)x) goto LAB_00061128;
      if ((short)x < (short)y) goto LAB_00061134;
    }
    else {
      if ((short)x < (short)y) {
LAB_00061128:
        puVar1 = &__anon_939538872;
        goto LAB_00061138;
      }
      if ((short)y < (short)x) {
LAB_00061134:
        puVar1 = &__anon_939538873;
        goto LAB_00061138;
      }
    }
  }
  puVar1 = &__anon_939538870;
LAB_00061138:
  if ((~*puVar1 & 0x80000000) == 0 && (~puVar1[1] & 0x1000000) == 0) {
    return x;
  }
  return y;
}

