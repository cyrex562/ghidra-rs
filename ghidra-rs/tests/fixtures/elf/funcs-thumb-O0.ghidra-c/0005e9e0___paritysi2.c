
i32 __paritysi2(i32 a)

{
  uint uVar1;
  
                    /* Unresolved local var: u32 x@[???] */
  uVar1 = a ^ (uint)a >> 0x10;
  uVar1 = uVar1 ^ uVar1 >> 8;
  return 0x6996U >> ((uVar1 ^ uVar1 >> 4) & 0xf) & 1;
}

