
/* WARNING: Unknown calling convention */

f64 fmax(f64 x,f64 y)

{
  bool bVar1;
  
  if (NAN((double)x)) {
    return y;
  }
  if (!NAN((double)y)) {
    if ((int)((uint)((ulonglong)y >> 0x20) ^ (uint)((ulonglong)x >> 0x20)) < 0) {
      bVar1 = (longlong)x < 0;
    }
    else {
      bVar1 = (double)x < (double)y;
    }
    if (bVar1) {
      x = y;
    }
  }
  return x;
}

