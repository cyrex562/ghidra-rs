
f32 roundf(f32 x)

{
  float fVar1;
  f32 fVar2;
  float fVar3;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: f32 f32_toint@[???]
                       Unresolved local var: u32 e@[???]
                       Unresolved local var: f32 y@[???] */
  fVar2 = x;
  if ((uint)ABS((float)x) >> 0x17 < 0x96) {
    fVar1 = ABS((float)x);
    if ((uint)ABS((float)x) >> 0x17 < 0x7e) {
      return (f32)((float)x * 0.0);
    }
    fVar3 = (fVar1 + 8388608.0 + -8388608.0) - fVar1;
    if (0.5 < fVar3) {
      fVar2 = (f32)(fVar1 + fVar3 + -1.0);
    }
    else {
      fVar2 = (f32)(fVar1 + fVar3);
      if (fVar3 <= -0.5) {
        fVar2 = (f32)((float)fVar2 + 1.0);
      }
    }
    if ((int)x < 0) {
      fVar2 = (f32)-(float)fVar2;
    }
  }
  return fVar2;
}

