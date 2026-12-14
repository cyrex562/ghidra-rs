
f64 ceil(f64 x)

{
  uint uVar1;
  f64 *pfVar2;
  double dVar3;
  
                    /* Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???]
                       Unresolved local var: f64 C@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: bool positive@[???] */
  if (((double)x != 0.0) &&
     (uVar1 = ((uint)((ulonglong)x >> 0x20) & 0x7fffffff) >> 0x14, uVar1 < 0x433)) {
    dVar3 = (double)x + -4503599627370496.0 + 4503599627370496.0;
    if (-1 < (longlong)x) {
      dVar3 = (double)x + 4503599627370496.0 + -4503599627370496.0;
    }
    dVar3 = dVar3 - (double)x;
    if (uVar1 < 0x3ff) {
      pfVar2 = (f64 *)&_CPI135_15;
      if (-1 < (longlong)x) {
        pfVar2 = (f64 *)&_CPI32_0;
      }
      return *pfVar2;
    }
    x = (f64)((double)x + dVar3);
    if (dVar3 < 0.0) {
      x = (f64)((double)x + 1.0);
    }
  }
  return x;
}

