
/* WARNING: Unknown calling convention */

compiler_rt_comparef_Order __cmpsf2(f32 a,f32 b)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_comparef_Order *pcVar2;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: f32 infT@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: i32 aInt@[DW_OP_reg4(a0)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: i32 bInt@[???]
                       Unresolved local var: u32 bAbs@[???] */
  pcVar2 = &__anon_973094272;
  if (((uint)ABS((float)a) < 0x7f800001) && ((uint)ABS((float)b) < 0x7f800001)) {
    if (ABS((float)b) == 0.0 && ABS((float)a) == 0.0) {
      pcVar2 = &__anon_973094274;
    }
    else if ((int)((uint)b & (uint)a) < 0) {
      if ((int)b < (int)a) {
        pcVar2 = &__anon_973094276;
      }
      else {
        pcVar2 = &__anon_973094277;
        if (a == b) {
          pcVar2 = &__anon_973094274;
        }
      }
    }
    else if ((int)a < (int)b) {
      pcVar2 = &__anon_973094276;
    }
    else {
      pcVar2 = &__anon_973094277;
      if (a == b) {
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

