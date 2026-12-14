
/* WARNING: Unknown calling convention */

f32 fminf(f32 x,f32 y)

{
  if (!NAN((float)x)) {
    if (NAN((float)y)) {
      y = x;
    }
    else if ((int)((uint)y ^ (uint)x) < 0) {
      y = y;
      if ((int)x < 0) {
        y = x;
      }
    }
    else {
      y = y;
      if ((float)x < (float)y) {
        y = x;
      }
    }
  }
  return y;
}

