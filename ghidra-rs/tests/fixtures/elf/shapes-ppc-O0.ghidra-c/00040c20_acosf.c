
/* WARNING: Unknown calling convention */

f32 acosf(f32 x)

{
  float fVar1;
  f32 fVar2;
  undefined4 in_f1;
  double dVar3;
  
  dVar3 = (double)CONCAT44(x,in_f1);
  fVar1 = (float)dVar3;
                    /* Unresolved local var: f32 pio2_hi@[???]
                       Unresolved local var: f32 pio2_lo@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: u32 hs@[???]
                       Unresolved local var: f32 df@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 w@[???] */
  if (((uint)fVar1 >> 0x17 & 0xff) < 0x7f) {
    if (((uint)fVar1 >> 0x18 & 0x7f) < 0x3f) {
      fVar2 = 9.18355e-41;
    }
    else if ((int)fVar1 < 0) {
                    /* Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 w@[???] */
      sqrtf((f32)((ulonglong)(double)((float)(dVar3 + 1.0) * 0.5) >> 0x20));
                    /* Unresolved local var: f32 pS0@[???]
                       Unresolved local var: f32 pS1@[???]
                       Unresolved local var: f32 pS2@[???]
                       Unresolved local var: f32 qS1@[???]
                       Unresolved local var: f64 p@[???]
                       Unresolved local var: f64 q@[???] */
      fVar2 = 9.18355e-41;
    }
    else {
      dVar3 = (double)((float)(1.0 - dVar3) * 0.5);
      sqrtf((f32)((ulonglong)dVar3 >> 0x20));
                    /* Unresolved local var: f64 p@[???]
                       Unresolved local var: f64 q@[???] */
      fVar2 = (f32)((uint)(float)dVar3 & 0xfffff000);
    }
  }
  else if (ABS(fVar1) == 1.0) {
    fVar2 = (f32)(~(uint)fVar1 >> 0x1d & 4);
  }
  else {
    fVar2 = 9.18355e-41;
  }
  return fVar2;
}

