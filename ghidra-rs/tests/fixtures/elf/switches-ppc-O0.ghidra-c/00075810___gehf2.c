
/* WARNING: Removing unreachable block (ram,0x000758e8) */
/* WARNING: Removing unreachable block (ram,0x000758cc) */

compiler_rt_comparef_Order __gehf2(u16 a,u16 b)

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
  pcVar1 = &__anon_637548980;
  if (((a & 0x7fff) < 0x7c01) && ((b & 0x7fff) < 0x7c01)) {
    if ((b & 0x7fff) != 0 || (a & 0x7fff) != 0) {
      if ((short)(b & a) < 0) {
        if ((short)b < (short)a) goto LAB_000758b8;
        if ((short)a < (short)b) goto LAB_000758d4;
      }
      else {
        if ((short)a < (short)b) {
LAB_000758b8:
          pcVar1 = &__anon_637548984;
          goto LAB_00075890;
        }
        if ((short)b < (short)a) {
LAB_000758d4:
          pcVar1 = &__anon_637548985;
          goto LAB_00075890;
        }
      }
    }
    pcVar1 = &__anon_637548982;
  }
  if ((pcVar1[1] & 0x1000000) == eq) {
    return lt;
  }
LAB_00075890:
  return *pcVar1;
}

