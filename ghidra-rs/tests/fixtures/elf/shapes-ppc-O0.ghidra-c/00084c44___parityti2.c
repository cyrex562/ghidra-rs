
i32 __parityti2(i128 *a)

{
  ulonglong in_r4;
  ulonglong uVar1;
  ulonglong in_r5;
  ulonglong in_r6;
  
                    /* Unresolved local var: u128 x@[???] */
  uVar1 = in_r4 ^ ZEXT48(a) ^ in_r5 ^ in_r6;
  uVar1 = (uVar1 & 0xffffffff) >> 0x10 ^ uVar1;
  uVar1 = (uVar1 & 0xffffffff) >> 8 ^ uVar1;
  return 0x6996U >> (((uint)((uVar1 & 0xffffffff) >> 4) ^ (uint)uVar1) & 0xf) & 1;
}

