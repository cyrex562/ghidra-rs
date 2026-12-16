
/* WARNING: Unknown calling convention */

f32 exp_f32(f32 x_)

{
  f32 in__r3;
  int n;
  f32 fVar1;
  float fVar2;
  undefined4 in_f1;
  double dVar3;
  undefined1 local_c [4];
  float local_8;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 xx@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 y@[???] */
  dVar3 = (double)CONCAT44(x_,in_f1);
  local_8 = (float)dVar3;
  if (NAN(dVar3)) {
    return in__r3;
  }
  fVar2 = ABS(local_8);
  if ((uint)fVar2 < 0x42aeac50) {
    if ((uint)fVar2 < 0x3eb17219) {
      if ((uint)fVar2 < 0x39000001) {
        return (f32)local_c;
      }
      n = 0;
      goto LAB_00065f18;
    }
                    /* Unresolved local var: f32 fk@[???] */
    if ((uint)fVar2 < 0x3f851593) {
      n = (-((int)local_8 >> 0x1f) ^ 1U) + ((int)local_8 >> 0x1f);
      goto LAB_00065f18;
    }
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return (f32)local_8;
    }
    if ((-1 < (int)local_8) && (0x42b17217 < (uint)fVar2)) {
      return (f32)&__init_array_end;
    }
    if (((int)local_8 < 0) && (0x42cff1b4 < (uint)fVar2)) {
      return (f32)&__init_array_end;
    }
  }
  n = (int)((float)(dVar3 * 1.4426950216293335) +
           *(float *)((int)&__anon_939537469 + ((uint)local_8 >> 0x1d & 4)));
LAB_00065f18:
  fVar1 = 0.0;
  if (n != 0) {
    fVar1 = ldexp__func_83(n,9.18355e-41);
  }
  return fVar1;
}

