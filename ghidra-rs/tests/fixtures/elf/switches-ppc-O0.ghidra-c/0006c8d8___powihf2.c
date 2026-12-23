
u16 __powihf2(u16 a,i32 b)

{
  u16 a_00;
  uint uVar1;
  
  a_00 = 0x3c00;
  uVar1 = b;
                    /* Unresolved local var: i32 x_b@[???]
                       Unresolved local var: f16 x_a@[???]
                       Unresolved local var: f16 r@[???] */
  while( true ) {
    if ((uVar1 & 1) != 0) {
      a_00 = __mulhf3(a_00,a);
    }
    if (uVar1 + 1 < 3) break;
    uVar1 = ((int)uVar1 >> 1) + (uint)((int)uVar1 < 0 && (uVar1 & 1) != 0);
    a = __mulhf3(a,a);
  }
  if (b < 0) {
    a_00 = __divhf3(0x3c00,a_00);
  }
  return a_00;
}

