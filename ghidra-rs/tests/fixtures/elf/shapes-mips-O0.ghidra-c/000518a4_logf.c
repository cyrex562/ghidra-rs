
f32 logf(f32 a)

{
  int iVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 ln2_hi@[???]
                       Unresolved local var: f32 ln2_lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 dk@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???] */
  if ((int)a < 0x800000) {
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
  fVar4 = (float)(int)(((int)a + 0x4afb0dU >> 0x17) + iVar1);
  fVar2 = (float)(((int)a + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar3 = fVar2 / (fVar2 + 2.0);
  fVar5 = fVar3 * fVar3;
  fVar6 = fVar5 * fVar5;
  return (f32)(fVar4 * 0.6931381 +
              fVar2 + ((fVar4 * 9.058001e-06 +
                       fVar3 * (fVar2 * fVar2 * 0.5 +
                               fVar5 * (fVar6 * 0.28498787 + 0.6666666) +
                               fVar6 * (fVar6 * 0.24279079 + 0.40000972))) - fVar2 * fVar2 * 0.5));
}

