
f32 __powisf2(f32 a,i32 b)

{
  f32 fVar1;
  
                    /* Unresolved local var: f32 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f32 r@[???] */
  for (fVar1 = a; 2 < (int)fVar1 + 1U;
      fVar1 = (f32)(((int)fVar1 >> 1) + (uint)((int)fVar1 < 0 && ((uint)fVar1 & 1) != 0))) {
  }
  if ((int)a < 0) {
    a = 9.18355e-41;
  }
  return a;
}

