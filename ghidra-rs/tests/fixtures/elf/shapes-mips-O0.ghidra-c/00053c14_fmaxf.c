
/* WARNING: Unknown calling convention */

f32 fmaxf(f32 x,f32 y)

{
  if (NAN((float)x)) {
    x = y;
  }
  else if (!NAN((float)y)) {
    if ((int)((uint)y ^ (uint)x) < 0) {
      x = x;
      if ((int)x < 0) {
        x = y;
      }
    }
    else {
      x = x;
      if ((float)x < (float)y) {
        x = y;
      }
    }
  }
  return x;
}

