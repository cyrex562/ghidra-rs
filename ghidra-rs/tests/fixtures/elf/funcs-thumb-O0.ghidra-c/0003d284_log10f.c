
/* WARNING: Unknown calling convention */

f32 log10f(f32 a)

{
  int iVar1;
  float fVar2;
  uint in_fpscr;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 ivln10hi@[???]
                       Unresolved local var: f32 ivln10lo@[???]
                       Unresolved local var: f32 log10_2hi@[???]
                       Unresolved local var: f32 log10_2lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 lo@[???]
                       Unresolved local var: f32 dk@[???] */
  if ((int)a < 0x800000) {
    in_fpscr = in_fpscr & 0xfffffff;
    if ((float)a == 0.0) {
      return (f32)(-1.0 / ((float)a * (float)a));
    }
    if ((int)a < 0) {
      return (f32)(((float)a - (float)a) / 0.0);
    }
    iVar1 = -0x98;
    a = (f32)((float)a * 33554432.0);
  }
  else {
    if (0xfe < (uint)a >> 0x17) {
      return a;
    }
    iVar1 = -0x7f;
    if (a == 1.0) {
      return 0.0;
    }
  }
  fVar3 = (float)(((int)a + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar4 = fVar3 / (fVar3 + 2.0);
  fVar7 = fVar4 * fVar4;
  fVar5 = fVar3 * fVar3 * 0.5;
  fVar6 = fVar7 * fVar7;
  fVar2 = (float)((uint)(fVar3 - fVar5) & 0xfffff000);
  fVar3 = ((fVar3 - fVar2) - fVar5) +
          fVar4 * (fVar5 + fVar6 * (fVar6 * 0.24279079 + 0.40000972) +
                           fVar7 * (fVar6 * 0.28498787 + 0.6666666));
  fVar4 = (float)VectorSignedToFloat(iVar1 + ((int)a + 0x4afb0dU >> 0x17),
                                     (byte)(in_fpscr >> 0x16) & 3);
  return (f32)((fVar3 + fVar2) * -3.168997e-05 + fVar4 * 7.903415e-07 + fVar3 * 0.43432617 +
               fVar2 * 0.43432617 + fVar4 * 0.3010292);
}

