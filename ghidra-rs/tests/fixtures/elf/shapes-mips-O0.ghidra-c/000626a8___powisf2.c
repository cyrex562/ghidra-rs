
f32 __powisf2(f32 a,i32 b)

{
  i32 iVar1;
  float fVar2;
  float fVar3;
  
                    /* Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f32 r@[???] */
  fVar3 = (float)a;
  if ((b & 1U) == 0) {
    fVar3 = 1.0;
  }
  if (2 < b + 1U) {
    iVar1 = b;
    fVar2 = fVar3;
    do {
      a = (f32)((float)a * (float)a);
      fVar3 = fVar2 * (float)a;
      if (-1 < (iVar1 - (iVar1 >> 0x1f)) * 0x40000000) {
        fVar3 = fVar2;
      }
      iVar1 = iVar1 / 2;
      fVar2 = fVar3;
    } while (2 < iVar1 + 1U);
  }
  if (b < 0) {
    fVar3 = 1.0 / fVar3;
  }
  return (f32)fVar3;
}

