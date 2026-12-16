
/* WARNING: Unknown calling convention */

f64 rint(f64 x)

{
  undefined4 uVar1;
  double dVar2;
  uint local_10;
  
                    /* Unresolved local var: f64 toint@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: f64 y@[???] */
  local_10 = (uint)((ulonglong)x >> 0x20);
  if (((local_10 & 0x7ff00000) == 0x43200000) || (uVar1 = 0, (local_10 >> 0x15 & 0x3ff) < 0x219)) {
    if ((longlong)x < 0) {
      dVar2 = (double)x + -4503599627370496.0 + 4503599627370496.0;
    }
    else {
      dVar2 = (double)x + 4503599627370496.0 + -4503599627370496.0;
    }
    uVar1 = 0x10000;
    if (dVar2 == 0.0) {
      if ((~local_10 & 0x80000000) == 0) {
        return 1.400177703034316e-309;
      }
      return 1.399668424044484e-309;
    }
  }
  return (f64)CONCAT44(local_10,uVar1);
}

