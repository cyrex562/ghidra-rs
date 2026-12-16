
/* WARNING: Unknown calling convention */

c_long lrint(f64 x)

{
  float *pfVar1;
  uint local_10;
  
                    /* Unresolved local var: u64 a@[???]
                       Unresolved local var: f64 toint@[???]
                       Unresolved local var: f64 y@[???] */
  local_10 = (uint)((ulonglong)x >> 0x20);
  if ((local_10 & 0x7ff00000) < 0x43200001) {
    if ((longlong)x < 0) {
      x = (f64)((double)x + -4503599627370496.0 + 4503599627370496.0);
    }
    else {
      x = (f64)((double)x + 4503599627370496.0 + -4503599627370496.0);
    }
    if ((double)x == 0.0) {
      if ((~local_10 & 0x80000000) == 0) {
        pfVar1 = (float *)&DAT_000101c0;
      }
      else {
        pfVar1 = (float *)&DAT_000101a8;
      }
      x = (f64)(double)*pfVar1;
    }
  }
  return (int)(double)x;
}

