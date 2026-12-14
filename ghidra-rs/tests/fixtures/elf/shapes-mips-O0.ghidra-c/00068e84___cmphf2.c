
compiler_rt_comparef_Order __cmphf2(u16 a,u16 b)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_comparef_Order *pcVar2;
  undefined2 in_register_00000012;
  undefined2 in_register_00000016;
  
                    /* Unresolved local var: i16 aInt@[DW_OP_reg4(a0)]
                       Unresolved local var: i16 bInt@[DW_OP_reg5(a1)]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???] */
  pcVar2 = &__anon_973094272;
  if (((a & 0x7fff) < 0x7c01) && ((b & 0x7fff) < 0x7c01)) {
    if ((b & 0x7fff) == 0 && (a & 0x7fff) == 0) {
      pcVar2 = &__anon_973094274;
    }
    else if ((short)(b & a) < 0) {
      if ((short)b < (short)a) {
        pcVar2 = &__anon_973094276;
      }
      else {
        pcVar2 = &__anon_973094277;
        if (CONCAT22(in_register_00000012,a) == CONCAT22(in_register_00000016,b)) {
          pcVar2 = &__anon_973094274;
        }
      }
    }
    else if ((short)a < (short)b) {
      pcVar2 = &__anon_973094276;
    }
    else {
      pcVar2 = &__anon_973094277;
      if (CONCAT22(in_register_00000012,a) == CONCAT22(in_register_00000016,b)) {
        pcVar2 = &__anon_973094274;
      }
    }
  }
  cVar1 = *pcVar2;
  if ((pcVar2[1] & gt) == eq) {
    cVar1 = gt;
  }
  return cVar1;
}

