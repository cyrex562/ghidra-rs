
f32 modff(f32 x,f32 *iptr)

{
  float fVar1;
  double in_f1;
  double dVar2;
  
                    /* Unresolved local var: math.modf.Modf(f32) r@[???] */
  if (in_f1 == -INFINITY) {
    *(undefined4 *)x = 0xff800000;
    return 9.18355e-41;
  }
  if (in_f1 == INFINITY) {
    *(undefined4 *)x = 0x7f800000;
    return 9.18355e-41;
  }
  if (NAN(in_f1)) {
    *(undefined4 *)x = 0x7fc00000;
    return 9.18355e-41;
  }
                    /* Unresolved local var: f32 ipart@[???] */
  fVar1 = (float)in_f1;
  dVar2 = in_f1;
  truncf((f32)((ulonglong)in_f1 >> 0x20));
  *(float *)x = (float)in_f1;
  if (dVar2 < 0.0) {
    if (-fVar1 == 0.0) {
      return 0.0;
    }
  }
  else if (-fVar1 == 0.0) {
    return 0.0;
  }
  return (f32)-fVar1;
}

