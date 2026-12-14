
f64 __powidf2(f64 a,i32 b)

{
  i32 iVar1;
  double dVar2;
  double dVar3;
  
                    /* Unresolved local var: f64 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f64 r@[???] */
  dVar3 = (double)a;
  if ((b & 1U) == 0) {
    dVar3 = 1.0;
  }
  if (2 < b + 1U) {
    iVar1 = b;
    dVar2 = dVar3;
    do {
      a = (f64)((double)a * (double)a);
      dVar3 = dVar2 * (double)a;
      if (-1 < (iVar1 - (iVar1 >> 0x1f)) * 0x40000000) {
        dVar3 = dVar2;
      }
      iVar1 = iVar1 / 2;
      dVar2 = dVar3;
    } while (2 < iVar1 + 1U);
  }
  if (b < 0) {
    dVar3 = 1.0 / dVar3;
  }
  return (f64)dVar3;
}

