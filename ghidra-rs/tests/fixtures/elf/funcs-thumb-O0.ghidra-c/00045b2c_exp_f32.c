
/* WARNING: Unknown calling convention */

f32 exp_f32(f32 x_)

{
  int iVar1;
  f32 fVar2;
  uint in_fpscr;
  float fVar3;
  i32 n;
  float fVar4;
  float fVar5;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 xx@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 y@[???] */
  if (NAN((float)x_)) {
    return x_;
  }
  fVar2 = (f32)ABS((float)x_);
  iVar1 = (int)x_ >> 0x1f;
  if ((uint)fVar2 < 0x42aeac50) {
    if ((uint)fVar2 < 0x3eb17219) {
      if ((uint)fVar2 < 0x39000001) {
        return (f32)((float)x_ + 1.0);
      }
      fVar4 = 0.0;
      n = 0;
      fVar3 = (float)x_;
      goto LAB_00045c48;
    }
                    /* Unresolved local var: f32 fk@[???] */
    if (0x3f851592 < (uint)fVar2) goto LAB_00045be8;
    n = (-iVar1 ^ 1U) + iVar1;
  }
  else {
    if (0x7f800000 < (uint)fVar2) {
      return x_;
    }
    if ((-1 < (int)x_) && (0x42b17217 < (uint)fVar2)) {
      return (f32)((float)x_ * 1.7014118e+38);
    }
    if ((0x7fffffff < (uint)x_) && (0x42cff1b4 < (uint)fVar2)) {
      return 0.0;
    }
LAB_00045be8:
    n = (i32)(*(float *)((int)&__anon_1006646818 + iVar1 * -4) + (float)x_ * 1.442695);
  }
  fVar4 = (float)VectorSignedToFloat(n,(byte)((in_fpscr & 0xfffffff) >> 0x16) & 3);
  x_ = (f32)((float)x_ + fVar4 * -0.69314575);
  fVar4 = fVar4 * 1.4286068e-06;
  fVar3 = (float)x_ - fVar4;
LAB_00045c48:
  fVar5 = fVar3 - fVar3 * fVar3 * (fVar3 * fVar3 * -0.0027667333 + 0.16666625);
  fVar3 = (float)x_ + ((fVar3 * fVar5) / (2.0 - fVar5) - fVar4) + 1.0;
  if (n == 0) {
    return (f32)fVar3;
  }
  fVar2 = ldexp__func_92((f32)fVar3,n);
  return fVar2;
}

