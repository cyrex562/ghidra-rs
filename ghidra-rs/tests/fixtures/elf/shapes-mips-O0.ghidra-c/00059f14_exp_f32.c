
f32 exp_f32(f32 x_)

{
  float in_f0;
  float fVar1;
  f32 fVar2;
  int iVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: i32 sign@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 xx@[???]
                       Unresolved local var: f32 c@[???]
                       Unresolved local var: f32 y@[???] */
  if (NAN(in_f0)) {
    return (f32)in_f0;
  }
  fVar1 = ABS(in_f0);
  iVar3 = (int)in_f0 >> 0x1f;
  if ((uint)fVar1 < 0x42aeac50) {
    if ((uint)fVar1 < 0x3eb17219) {
      if ((uint)fVar1 < 0x39000001) {
        return (f32)(in_f0 + 1.0);
      }
      iVar3 = 0;
      fVar4 = 0.0;
      fVar1 = in_f0;
      fVar5 = in_f0;
      goto LAB_0005a060;
    }
                    /* Unresolved local var: f32 fk@[???] */
    if (0x3f851592 < (uint)fVar1) goto LAB_0005a018;
    iVar3 = (-iVar3 ^ 1U) + iVar3;
  }
  else {
    if (0x7f800000 < (uint)fVar1) {
      return (f32)in_f0;
    }
    if ((-1 < (int)in_f0) && (0x42b17217 < (uint)fVar1)) {
      return (f32)(in_f0 * 1.7014118e+38);
    }
    if (((int)in_f0 < 0) && (0x42cff1b4 < (uint)fVar1)) {
      return 0.0;
    }
LAB_0005a018:
    iVar3 = (int)(in_f0 * 1.442695 + *(float *)((int)&__anon_973092863 + iVar3 * -4));
  }
  fVar1 = (float)iVar3 * -0.69314575 + in_f0;
  fVar4 = (float)iVar3 * 1.4286068e-06;
  fVar5 = fVar1 - fVar4;
LAB_0005a060:
  fVar6 = fVar5 - fVar5 * fVar5 * (fVar5 * fVar5 * -0.0027667333 + 0.16666625);
  fVar2 = (f32)(fVar1 + ((fVar5 * fVar6) / (2.0 - fVar6) - fVar4) + 1.0);
  if (iVar3 != 0) {
    fVar2 = ldexp__func_83(x_,(i32)in_f0);
  }
  return fVar2;
}

