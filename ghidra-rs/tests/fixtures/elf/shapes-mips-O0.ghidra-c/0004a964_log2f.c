
f32 log2f(f32 a)

{
  float fVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 ivln2hi@[???]
                       Unresolved local var: f32 ivln2lo@[???]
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
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 hi@[???]
                       Unresolved local var: f32 lo@[???] */
  if ((int)a < 0x800000) {
    if ((float)a == 0.0) {
      return (f32)(-1.0 / ((float)a * (float)a));
    }
    if ((int)a < 0) {
      return (f32)(((float)a - (float)a) / 0.0);
    }
    iVar2 = -0x98;
    a = (f32)((float)a * 33554432.0);
  }
  else {
    if (0xfe < (uint)a >> 0x17) {
      return a;
    }
    iVar2 = -0x7f;
    if (a == 1.0) {
      return 0.0;
    }
  }
  fVar3 = (float)(((int)a + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar4 = fVar3 / (fVar3 + 2.0);
  fVar6 = fVar4 * fVar4;
  fVar7 = fVar6 * fVar6;
  fVar5 = fVar3 * fVar3 * 0.5;
  fVar1 = (float)((uint)(fVar3 - fVar5) & 0xfffff000);
  fVar3 = fVar4 * (fVar3 * fVar3 * 0.5 +
                  fVar6 * (fVar7 * 0.28498787 + 0.6666666) +
                  fVar7 * (fVar7 * 0.24279079 + 0.40000972)) + ((fVar3 - fVar1) - fVar5);
  return (f32)(fVar1 * 1.4428711 + fVar3 * 1.4428711 + (fVar3 + fVar1) * -0.00017605285 +
              (float)(int)(((int)a + 0x4afb0dU >> 0x17) + iVar2));
}

