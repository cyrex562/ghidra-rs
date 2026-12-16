
/* WARNING: Unknown calling convention */

f32 cbrtf(f32 x)

{
  float fVar1;
  double dVar2;
  undefined4 in_f1;
  
  dVar2 = (double)CONCAT44(x,in_f1);
  fVar1 = (float)dVar2;
                    /* Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 B1@[???]
                       Unresolved local var: u32 B2@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???] */
  if (0xfe < ((uint)fVar1 >> 0x17 & 0xff)) {
    return (f32)fVar1;
  }
  if (((uint)fVar1 & 0x7f800000) == 0) {
    if (ABS(fVar1) == 0.0) {
      return (f32)ABS(fVar1);
    }
    dVar2 = (double)(float)(dVar2 * 16777216.0);
  }
  return (f32)((uint)(float)dVar2 & 0x80000000);
}

