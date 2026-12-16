
/* WARNING: Unknown calling convention */

f64 exp_f64(f64 x_)

{
  ulonglong in_r3;
  ulonglong in_r4;
  f64 fVar1;
  undefined1 uStack00000000;
  f64 in_stack_ffffffc8;
  uint local_10;
  
                    /* Unresolved local var: f64 x@[???]
                       Unresolved local var: f64 ln2hi@[???]
                       Unresolved local var: f64 ln2lo@[???]
                       Unresolved local var: f64 invln2@[???]
                       Unresolved local var: f64 P1@[???]
                       Unresolved local var: f64 P2@[???]
                       Unresolved local var: f64 P3@[???]
                       Unresolved local var: f64 P4@[???]
                       Unresolved local var: f64 P5@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u64 hx@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f64 hi@[???]
                       Unresolved local var: f64 lo@[???]
                       Unresolved local var: f64 xx@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 y@[???] */
  if (NAN((double)x_)) goto LAB_00065da0;
  local_10 = (uint)((ulonglong)x_ >> 0x20);
  in_r3 = (ulonglong)local_10;
  in_r4 = (ulonglong)local_10 & 0x7fffffff;
  if (in_r4 < 0x4086232b) {
    if (in_r4 < 0x3fd62e43) {
      if (in_r4 < 0x3e300001) {
        in_r3 = ZEXT48(&uStack00000000) - 0x18;
        goto LAB_00065da0;
      }
      in_r3 = 0;
    }
    else {
                    /* Unresolved local var: f64 dk@[???] */
      if (0x3ff0a2b2 < in_r4) goto LAB_00065c84;
      in_r3 = ((ulonglong)(local_10 >> 0x1f) ^ 1) - (ulonglong)(local_10 >> 0x1f);
    }
  }
  else {
    if (0x7ff00000 < in_r4) goto LAB_00065da0;
    in_r4 = 0x10000;
    if (709.782712893384 < (double)x_) {
      in_r3 = 0x10000;
      goto LAB_00065da0;
    }
    if (((double)x_ < -708.3964185322641) &&
       (in_r4 = ZEXT48(&uStack00000000) - 0x20, (double)x_ < -745.1332191019411)) {
      in_r3 = 0x10000;
      goto LAB_00065da0;
    }
LAB_00065c84:
    in_r3 = (ulonglong)
            (uint)(int)((double)x_ * 1.4426950408889634 +
                       *(double *)(__anon_939537430 + (local_10 >> 0x1c & 8)));
  }
  in_r4 = 0x10000;
  if ((in_r3 & 0xffffffff) != 0) {
    fVar1 = ldexp__func_29(in_stack_ffffffc8,(i32)in_r3);
    in_r3 = (ulonglong)fVar1 >> 0x20;
    in_r4 = (ulonglong)fVar1 & 0xffffffff;
  }
LAB_00065da0:
  return (f64)CONCAT44((int)in_r3,(int)in_r4);
}

