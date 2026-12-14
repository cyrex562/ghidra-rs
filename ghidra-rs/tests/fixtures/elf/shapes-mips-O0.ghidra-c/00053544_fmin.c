
f64 fmin(f64 x,f64 y)

{
  if (!NAN((double)x)) {
    if (NAN((double)y)) {
      y = x;
    }
    else if ((int)((uint)((ulonglong)y >> 0x20) ^ (uint)((ulonglong)x >> 0x20)) < 0) {
      y = y;
      if ((longlong)x < 0) {
        y = x;
      }
    }
    else {
      y = y;
      if ((double)x < (double)y) {
        y = x;
      }
    }
  }
  return y;
}

