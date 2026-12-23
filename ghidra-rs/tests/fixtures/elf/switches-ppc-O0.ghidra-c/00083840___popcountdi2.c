
i32 __popcountdi2(i64 a)

{
  ulonglong in_r3;
  ulonglong uVar1;
  ulonglong in_r4;
  ulonglong uVar2;
  
                    /* Unresolved local var: u64 x@[???] */
  uVar1 = in_r3 - ((in_r3 & 0xffffffff) >> 1 & 0x55555555);
  uVar2 = in_r4 - ((in_r4 & 0xffffffff) >> 1 & 0x55555555);
  uVar1 = (uVar1 & 0x33333333) + ((uVar1 & 0xffffffff) >> 2 & 0x33333333);
  uVar2 = (uVar2 & 0x33333333) + ((uVar2 & 0xffffffff) >> 2 & 0x33333333);
  return ((uint)((ulonglong)
                 ((longlong)(int)((int)uVar2 + (int)(uVar2 >> 4) & 0xf0f0f0f) * 0x1010101) >> 0x18)
         & 0xff) + ((uint)((ulonglong)
                           ((longlong)(int)((int)uVar1 + (int)(uVar1 >> 4) & 0xf0f0f0f) * 0x1010101)
                          >> 0x18) & 0xff);
}

