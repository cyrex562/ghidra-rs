
i32 __paritysi2(i32 a)

{
  uint uVar1;
  
                    /* Unresolved local var: u32 x@[???] */
  uVar1 = (uint)a >> 0x10 ^ a;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return 0x6996U >> ((uVar1 >> 4 ^ uVar1) & 0xf) & 1;
}

