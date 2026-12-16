
i32 __popcountti2(i128 *a)

{
  ulonglong uVar1;
  ulonglong in_r4;
  ulonglong uVar2;
  ulonglong in_r5;
  ulonglong uVar3;
  ulonglong in_r6;
  ulonglong uVar4;
  
                    /* Unresolved local var: u128 x@[???] */
  uVar1 = ZEXT48(a) - ((ulonglong)((uint)a >> 1) & 0x55555555);
  uVar2 = in_r4 - ((in_r4 & 0xffffffff) >> 1 & 0x55555555);
  uVar3 = in_r5 - ((in_r5 & 0xffffffff) >> 1 & 0x55555555);
  uVar4 = in_r6 - ((in_r6 & 0xffffffff) >> 1 & 0x55555555);
  uVar2 = (uVar2 & 0x33333333) + ((uVar2 & 0xffffffff) >> 2 & 0x33333333);
  uVar3 = (uVar3 & 0x33333333) + ((uVar3 & 0xffffffff) >> 2 & 0x33333333);
  uVar1 = (uVar1 & 0x33333333) + ((uVar1 & 0xffffffff) >> 2 & 0x33333333);
  uVar4 = (uVar4 & 0x33333333) + ((uVar4 & 0xffffffff) >> 2 & 0x33333333);
  return ((uint)((ulonglong)
                 ((longlong)(int)((int)uVar4 + (int)(uVar4 >> 4) & 0xf0f0f0f) * 0x1010101) >> 0x18)
         & 0xff) + ((uint)((ulonglong)
                           ((longlong)(int)((int)uVar3 + (int)(uVar3 >> 4) & 0xf0f0f0f) * 0x1010101)
                          >> 0x18) & 0xff) +
         ((uint)((ulonglong)
                 ((longlong)(int)((int)uVar2 + (int)(uVar2 >> 4) & 0xf0f0f0f) * 0x1010101) >> 0x18)
         & 0xff) + ((uint)((ulonglong)
                           ((longlong)(int)((int)uVar1 + (int)(uVar1 >> 4) & 0xf0f0f0f) * 0x1010101)
                          >> 0x18) & 0xff);
}

