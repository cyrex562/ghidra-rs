
f64 __powidf2(f64 a,i32 b)

{
  uint uVar1;
  int iVar2;
  double dVar3;
  f64 fVar4;
  
                    /* Unresolved local var: f64 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f64 r@[???] */
  dVar3 = (double)a;
  if ((b & 1U) == 0) {
    dVar3 = 1.0;
  }
  if (2 < b + 1U) {
    iVar2 = b;
    fVar4 = (f64)dVar3;
    do {
      a = (f64)((double)a * (double)a);
      uVar1 = iVar2 / 2;
      iVar2 = iVar2 / 2;
      dVar3 = (double)fVar4 * (double)a;
      if ((uVar1 & 1) == 0) {
        dVar3 = (double)fVar4;
      }
      fVar4 = (f64)dVar3;
    } while (2 < uVar1 + 1);
  }
  if (b < 0) {
    dVar3 = 1.0 / dVar3;
  }
  return (f64)dVar3;
}

