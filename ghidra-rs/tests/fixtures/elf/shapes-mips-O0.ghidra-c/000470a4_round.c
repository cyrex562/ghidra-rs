
f64 round(f64 x)

{
  uint uVar1;
  f64 fVar2;
  double dVar3;
  double dVar4;
  
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 f64_toint@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???]
                       Unresolved local var: f64 y@[???] */
  uVar1 = ((uint)((ulonglong)x >> 0x20) & 0x7fffffff) >> 0x14;
  fVar2 = x;
  if (uVar1 < 0x433) {
    dVar3 = ABS((double)x);
    if (uVar1 < 0x3fe) {
      return (f64)((double)x * 0.0);
    }
    dVar4 = (dVar3 + 4503599627370496.0 + -4503599627370496.0) - dVar3;
    if (0.5 < dVar4) {
      fVar2 = (f64)(dVar3 + dVar4 + -1.0);
    }
    else {
      fVar2 = (f64)(dVar3 + dVar4);
      if (dVar4 <= -0.5) {
        fVar2 = (f64)((double)fVar2 + 1.0);
      }
    }
    if ((longlong)x < 0) {
      fVar2 = (f64)-(double)fVar2;
    }
  }
  return fVar2;
}

