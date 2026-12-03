
f32 __powisf2(f32 a,i32 b)

{
  uint uVar1;
  int iVar2;
  float fVar3;
  f32 fVar4;
  
                    /* Unresolved local var: f32 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f32 r@[???] */
  fVar3 = (float)a;
  if ((b & 1U) == 0) {
    fVar3 = 1.0;
  }
  if (2 < b + 1U) {
    iVar2 = b;
    fVar4 = (f32)fVar3;
    do {
      a = (f32)((float)a * (float)a);
      uVar1 = iVar2 / 2;
      iVar2 = iVar2 / 2;
      fVar3 = (float)fVar4 * (float)a;
      if ((uVar1 & 1) == 0) {
        fVar3 = (float)fVar4;
      }
      fVar4 = (f32)fVar3;
    } while (2 < uVar1 + 1);
  }
  if (b < 0) {
    fVar3 = 1.0 / fVar3;
  }
  return (f32)fVar3;
}

