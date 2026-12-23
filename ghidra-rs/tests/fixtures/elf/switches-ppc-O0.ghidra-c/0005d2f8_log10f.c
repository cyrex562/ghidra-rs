
/* WARNING: Unknown calling convention */

f32 log10f(f32 a)

{
  float fVar1;
  f32 fVar2;
  undefined4 in_f1;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 ivln10hi@[???]
                       Unresolved local var: f32 ivln10lo@[???]
                       Unresolved local var: f32 log10_2hi@[???]
                       Unresolved local var: f32 log10_2lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 t2@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 dk@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  if ((int)fVar1 < 0x800000) {
    if ((double)CONCAT44(a,in_f1) != 0.0) {
      if ((int)fVar1 < 0) {
        return 9.18355e-41;
      }
      return 9.18355e-41;
    }
    fVar2 = 9.18355e-41;
  }
  else {
    fVar2 = (f32)((uint)fVar1 >> 0x17);
    if ((uint)fVar2 < 0xff) {
      if (fVar1 == 1.0) {
        return 9.18355e-41;
      }
      return 9.18355e-41;
    }
  }
  return fVar2;
}

