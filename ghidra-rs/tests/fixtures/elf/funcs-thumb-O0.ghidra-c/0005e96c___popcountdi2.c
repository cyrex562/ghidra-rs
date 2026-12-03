
i32 __popcountdi2(i64 a)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 x@[???] */
  uVar1 = (uint)a - ((uint)a >> 1 & 0x55555555);
  uVar1 = (uVar1 & 0x33333333) + (uVar1 >> 2 & 0x33333333);
  uVar2 = uVar2 - (uVar2 >> 1 & 0x55555555);
  uVar2 = (uVar2 & 0x33333333) + (uVar2 >> 2 & 0x33333333);
  return ((uVar1 + (uVar1 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18) +
         ((uVar2 + (uVar2 >> 4) & 0xf0f0f0f) * 0x1010101 >> 0x18);
}

