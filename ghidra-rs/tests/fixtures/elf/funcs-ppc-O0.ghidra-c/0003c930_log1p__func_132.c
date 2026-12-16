
/* WARNING: Unknown calling convention */

f32 log1p__func_132(f32 x)

{
  float fVar1;
  undefined4 in_f1;
  undefined1 local_1c [28];
  
                    /* Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 t2@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 dk@[???]
                       Unresolved local var: f32 R@[???] */
  fVar1 = (float)(double)CONCAT44(x,in_f1);
  if ((int)fVar1 < 0x3ed413d0) {
    if (fVar1 == -1.0) {
      return 9.18355e-41;
    }
    if (0xbf800000 < (uint)fVar1) {
      return 9.18355e-41;
    }
    if (((uint)fVar1 >> 0x17 & 0xff) < 0x67) {
      if (((uint)fVar1 & 0x7f800000) == 0) {
        return (f32)local_1c;
      }
      return (f32)((uint)fVar1 & 0x7f800000);
    }
  }
  else if (0xfe < (uint)fVar1 >> 0x17) {
    return (f32)((uint)fVar1 >> 0x17);
  }
  return 9.18355e-41;
}

