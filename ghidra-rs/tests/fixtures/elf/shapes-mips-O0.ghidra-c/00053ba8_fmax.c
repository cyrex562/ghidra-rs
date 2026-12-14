
f64 fmax(f64 x,f64 y)

{
  if (NAN((double)x)) {
    x = y;
  }
  else if (!NAN((double)y)) {
    if ((int)((uint)((ulonglong)y >> 0x20) ^ (uint)((ulonglong)x >> 0x20)) < 0) {
      x = x;
      if ((longlong)x < 0) {
        x = y;
      }
    }
    else {
      x = x;
      if ((double)x < (double)y) {
        x = y;
      }
    }
  }
  return x;
}

