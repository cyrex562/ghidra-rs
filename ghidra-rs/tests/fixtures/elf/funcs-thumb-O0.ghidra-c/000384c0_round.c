
/* WARNING: Unknown calling convention */

f64 round(f64 x)

{
  uint uVar1;
  double dVar2;
  double dVar3;
  
                    /* Unresolved local var: f64 f64_toint@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: f64 y@[???]
                       Unresolved local var: u64 e@[???] */
  uVar1 = ((uint)((ulonglong)x >> 0x20) & 0x7fffffff) >> 0x14;
  if (0x432 < uVar1) {
    return x;
  }
  dVar2 = ABS((double)x);
  if (uVar1 < 0x3fe) {
    return (f64)((double)x * 0.0);
  }
  dVar3 = (dVar2 + 4503599627370496.0 + -4503599627370496.0) - dVar2;
  if (dVar3 <= 0.5) {
    dVar2 = dVar2 + dVar3;
    if (dVar3 <= -0.5) {
      dVar3 = dVar2 + 1.0;
      if ((longlong)x < 0) {
        dVar3 = -(dVar2 + 1.0);
      }
      return (f64)dVar3;
    }
  }
  else {
    dVar2 = dVar2 + dVar3 + -1.0;
  }
  if ((longlong)x < 0) {
    dVar2 = -dVar2;
  }
  return (f64)dVar2;
}

