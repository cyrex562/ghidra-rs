
/* WARNING: Unknown calling convention */

f32 copysignf(f32 x,f32 y)

{
  f32 fVar1;
  undefined4 in_f2;
  
                    /* Unresolved local var: u32 sgn@[???]
                       Unresolved local var: u32 sign_bit_mask@[???] */
  fVar1 = (f32)((uint)(float)(double)CONCAT44(y,in_f2) & 0x80000000);
  if (((uint)(float)(double)CONCAT44(y,in_f2) & 0x80000000) == 0) {
    return fVar1;
  }
  return fVar1;
}

