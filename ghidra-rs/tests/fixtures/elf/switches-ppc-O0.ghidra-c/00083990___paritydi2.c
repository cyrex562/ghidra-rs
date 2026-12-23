
i32 __paritydi2(i64 a)

{
  ulonglong in_r3;
  ulonglong in_r4;
  ulonglong uVar1;
  
                    /* Unresolved local var: u64 x@[???] */
  uVar1 = ((in_r3 ^ in_r4) & 0xffffffff) >> 0x10 ^ in_r3 ^ in_r4;
  uVar1 = (uVar1 & 0xffffffff) >> 8 ^ uVar1;
  return 0x6996U >> (((uint)((uVar1 & 0xffffffff) >> 4) ^ (uint)uVar1) & 0xf) & 1;
}

