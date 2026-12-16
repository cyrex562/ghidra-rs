
/* WARNING: Unknown calling convention */

f64 asin(f64 x)

{
  ulonglong in_r4;
  ulonglong uVar1;
  f64 fVar2;
  uint local_28;
  
                    /* Unresolved local var: f64 pio2_hi@[???]
                       Unresolved local var: f64 pio2_lo@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: u64 hs@[???]
                       Unresolved local var: f64 f@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 x_local@[???] */
  local_28 = (uint)((ulonglong)x >> 0x20);
  uVar1 = (ulonglong)local_28 & 0x7fffffff;
  if (uVar1 < 0x3ff00000) {
    if ((local_28 >> 0x15 & 0x3ff) < 0x1ff) {
      uVar1 = (uVar1 - 0x100000 & 0xffffffff) >> 0x16;
      if (0xf8 < uVar1) {
                    /* Unresolved local var: f64 pS0@[???]
                       Unresolved local var: f64 pS1@[???]
                       Unresolved local var: f64 pS2@[???]
                       Unresolved local var: f64 pS3@[???]
                       Unresolved local var: f64 pS4@[???]
                       Unresolved local var: f64 pS5@[???]
                       Unresolved local var: f64 qS1@[???]
                       Unresolved local var: f64 qS2@[???]
                       Unresolved local var: f64 qS3@[???]
                       Unresolved local var: f64 qS4@[???]
                       Unresolved local var: f64 p@[???]
                       Unresolved local var: f64 q@[???] */
        uVar1 = 0x10000;
      }
    }
    else {
      fVar2 = sqrt((f64)((1.0 - ABS((double)x)) * 0.5));
      in_r4 = (ulonglong)fVar2 & 0xffffffff;
                    /* Unresolved local var: f64 pS0@[???]
                       Unresolved local var: f64 pS1@[???]
                       Unresolved local var: f64 pS2@[???]
                       Unresolved local var: f64 pS3@[???]
                       Unresolved local var: f64 pS4@[???]
                       Unresolved local var: f64 pS5@[???]
                       Unresolved local var: f64 qS1@[???]
                       Unresolved local var: f64 qS2@[???]
                       Unresolved local var: f64 qS3@[???]
                       Unresolved local var: f64 qS4@[???]
                       Unresolved local var: f64 q@[???]
                       Unresolved local var: f64 p@[???] */
      if (uVar1 < 0x3fef3333) {
        in_r4 = 0;
      }
      uVar1 = 0x10000;
      if ((longlong)x < 0) {
        uVar1 = 0x10000;
      }
    }
  }
  else {
                    /* Unresolved local var: u32 lx@[???] */
    in_r4 = uVar1 - 0x3ff00000;
    if (in_r4 == 0 && ((ulonglong)x & 0xffffffff) == 0) {
      uVar1 = 0x10000;
    }
    else {
      uVar1 = 0x10000;
    }
  }
  return (f64)CONCAT44((int)uVar1,(int)in_r4);
}

