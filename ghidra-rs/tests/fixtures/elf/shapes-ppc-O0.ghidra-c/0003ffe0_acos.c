
/* WARNING: Unknown calling convention */

f64 acos(f64 x)

{
  uint uVar1;
  ulonglong uVar2;
  f64 fVar3;
  uint local_20;
  
                    /* Unresolved local var: u32 hx@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f64 pio2_hi@[???]
                       Unresolved local var: f64 pio2_lo@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 df@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 w@[???] */
  local_20 = (uint)((ulonglong)x >> 0x20);
  uVar2 = (ulonglong)local_20 & 0x7fffffff;
  if ((local_20 >> 0x14 & 0x7ff) < 0x3ff) {
    if ((local_20 >> 0x15 & 0x3ff) < 0x1ff) {
      uVar1 = 0x10000;
      if (0x3c600000 < uVar2) {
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
        uVar2 = 0x10000;
      }
    }
    else {
      if ((longlong)x < 0) {
                    /* Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 w@[???] */
        fVar3 = sqrt((f64)(((double)x + 1.0) * 0.5));
        uVar2 = (ulonglong)fVar3 & 0xffffffff;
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
      }
      else {
        sqrt((f64)((1.0 - (double)x) * 0.5));
        uVar2 = 0x10000;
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
      }
      uVar1 = 0x10000;
    }
  }
  else {
                    /* Unresolved local var: u32 lx@[???] */
    uVar2 = uVar2 - 0x3ff00000 | (ulonglong)x & 0xffffffff;
    if (uVar2 == 0) {
      uVar1 = ~local_20 >> 0x1c & 8;
      uVar2 = ZEXT48(&DAT_00010370);
    }
    else {
      uVar1 = 0x10000;
    }
  }
  return (f64)CONCAT44(uVar1,(int)uVar2);
}

