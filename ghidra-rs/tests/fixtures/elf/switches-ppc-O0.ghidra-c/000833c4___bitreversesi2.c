
u32 __bitreversesi2(u32 a)

{
  ulonglong uVar1;
  
                    /* Unresolved local var: u32 t@[???] */
  uVar1 = (ulonglong)(a >> 1) & 0x55555555 | ((ulonglong)a & 0x55555555) << 1;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  return (uint)(uVar1 << 8) & 0xff0000 | (uint)(uVar1 << 0x18) | (uint)(uVar1 >> 8) & 0xff00ff00;
}

