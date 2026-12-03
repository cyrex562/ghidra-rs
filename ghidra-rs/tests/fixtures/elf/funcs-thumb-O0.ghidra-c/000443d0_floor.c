
/* WARNING: Unknown calling convention */

f64 floor(f64 x)

{
  uint uVar1;
  uint uVar2;
  f64 fVar3;
  double dVar4;
  double dVar5;
  
                    /* Unresolved local var: f64 C@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???]
                       Unresolved local var: f64 y@[???] */
  uVar1 = (uint)((ulonglong)x >> 0x20);
  uVar2 = (uVar1 & 0x7fffffff) >> 0x14;
  if (((double)x != 0.0) && (uVar2 < 0x433)) {
    dVar5 = (double)x + -4503599627370496.0 + 4503599627370496.0;
    if (uVar1 < 0x80000000) {
      dVar5 = (double)x + 4503599627370496.0 + -4503599627370496.0;
    }
    if (uVar2 < 0x3ff) {
      fVar3 = -1.0;
      if (-1 < (longlong)x) {
        fVar3 = 0.0;
      }
      return fVar3;
    }
    dVar4 = (double)x + (dVar5 - (double)x);
    if (dVar5 - (double)x <= 0.0) {
      return (f64)dVar4;
    }
    x = (f64)(dVar4 + -1.0);
  }
  return x;
}

