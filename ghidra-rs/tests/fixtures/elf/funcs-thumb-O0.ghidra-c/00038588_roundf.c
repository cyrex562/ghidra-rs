
/* WARNING: Unknown calling convention */

f32 roundf(f32 x)

{
  float fVar1;
  float fVar2;
  
                    /* Unresolved local var: f32 f32_toint@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 e@[???]
                       Unresolved local var: f32 y@[???] */
  if (0x95 < (uint)ABS((float)x) >> 0x17) {
    return x;
  }
  fVar1 = ABS((float)x);
  if ((uint)ABS((float)x) >> 0x17 < 0x7e) {
    return (f32)((float)x * DAT_00038638);
  }
  fVar2 = (fVar1 + DAT_00038630 + DAT_00038634) - fVar1;
  if (fVar2 <= 0.5) {
    fVar1 = fVar1 + fVar2;
    if (fVar2 <= -0.5) {
      fVar1 = fVar1 + 1.0;
    }
    if ((int)x < 0) {
      fVar1 = -fVar1;
    }
    return (f32)fVar1;
  }
  fVar1 = fVar1 + fVar2 + -1.0;
  if ((int)x < 0) {
    fVar1 = -fVar1;
  }
  return (f32)fVar1;
}

