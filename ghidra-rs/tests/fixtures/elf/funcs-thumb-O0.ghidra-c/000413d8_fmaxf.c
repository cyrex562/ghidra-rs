
f32 fmaxf(f32 x,f32 y)

{
  bool bVar1;
  
  if (NAN((float)x)) {
    return y;
  }
  if (!NAN((float)y)) {
    if ((int)((uint)y ^ (uint)x) < 0) {
      bVar1 = (int)x < 0;
    }
    else {
      bVar1 = (float)x < (float)y;
    }
    if (bVar1) {
      x = y;
    }
  }
  return x;
}

