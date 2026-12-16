
f64 __powidf2(f64 a,i32 b)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: f64 x_a@[???]
                       Unresolved local var: i32 x_b@[???]
                       Unresolved local var: bool is_recip@[???]
                       Unresolved local var: f64 r@[???] */
  uVar2 = b;
  uVar1 = b + 1;
  while (2 < uVar2 + 1) {
    uVar2 = ((int)uVar2 >> 1) + (uint)((int)uVar2 < 0 && (uVar2 & 1) != 0);
    uVar1 = uVar2;
  }
  if (b < 0) {
    b = 0x10000;
  }
  return (f64)CONCAT44(b,uVar1);
}

