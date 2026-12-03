
f32 fminf(f32 x,f32 y)

{
  bool bVar1;
  
  if (!NAN((float)x)) {
    if (NAN((float)y)) {
      return x;
    }
    if ((int)((uint)y ^ (uint)x) < 0) {
      bVar1 = (int)x < 0;
    }
    else {
      bVar1 = (float)x < (float)y;
    }
    if (bVar1) {
      y = x;
    }
  }
  return y;
}

