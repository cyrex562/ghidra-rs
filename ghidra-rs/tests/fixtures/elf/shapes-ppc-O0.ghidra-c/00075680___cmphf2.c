
/* WARNING: Removing unreachable block (ram,0x00075758) */
/* WARNING: Removing unreachable block (ram,0x0007573c) */

compiler_rt_comparef_Order __cmphf2(u16 a,u16 b)

{
  compiler_rt_comparef_Order *pcVar1;
  
                    /* Unresolved local var: i16 aInt@[???]
                       Unresolved local var: i16 bInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 aAbs@[???] */
  pcVar1 = &__anon_939538868;
  if (((a & 0x7fff) < 0x7c01) && ((b & 0x7fff) < 0x7c01)) {
    if ((b & 0x7fff) != 0 || (a & 0x7fff) != 0) {
      if ((short)(b & a) < 0) {
        if ((short)b < (short)a) goto LAB_00075728;
        if ((short)a < (short)b) goto LAB_00075744;
      }
      else {
        if ((short)a < (short)b) {
LAB_00075728:
          pcVar1 = &__anon_939538872;
          goto LAB_00075700;
        }
        if ((short)b < (short)a) {
LAB_00075744:
          pcVar1 = &__anon_939538873;
          goto LAB_00075700;
        }
      }
    }
    pcVar1 = &__anon_939538870;
  }
  if ((pcVar1[1] & 0x1000000) == eq) {
    return gt;
  }
LAB_00075700:
  return *pcVar1;
}

