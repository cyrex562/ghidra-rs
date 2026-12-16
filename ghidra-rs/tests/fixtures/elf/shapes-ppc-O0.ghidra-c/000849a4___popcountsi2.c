
i32 __popcountsi2(i32 a)

{
  ulonglong uVar1;
  
                    /* Unresolved local var: u32 x@[???] */
  uVar1 = (ulonglong)(uint)a - ((ulonglong)((uint)a >> 1) & 0x55555555);
  uVar1 = (uVar1 & 0x33333333) + ((uVar1 & 0xffffffff) >> 2 & 0x33333333);
  return (uint)((ulonglong)((longlong)(int)((int)uVar1 + (int)(uVar1 >> 4) & 0xf0f0f0f) * 0x1010101)
               >> 0x18) & 0xff;
}

