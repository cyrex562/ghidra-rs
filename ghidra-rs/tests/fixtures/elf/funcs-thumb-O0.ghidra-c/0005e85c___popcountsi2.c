
i32 __popcountsi2(i32 a)

{
  uint uVar1;
  
                    /* Unresolved local var: u32 x@[???] */
  uVar1 = a - ((uint)a >> 1 & 0x55555555);
  uVar1 = (uVar1 & 0x33333333) + (uVar1 >> 2 & 0x33333333);
  return (uVar1 + (uVar1 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18;
}

