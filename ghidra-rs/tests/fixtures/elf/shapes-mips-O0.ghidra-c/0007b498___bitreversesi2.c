
u32 __bitreversesi2(u32 a)

{
  uint uVar1;
  
                    /* Unresolved local var: u32 t@[???] */
  uVar1 = (((a >> 0x10) << 0x18 | (a >> 0x18) << 0x10) >> 0x10) +
          ((a & 0xff) << 8 | a >> 8 & 0xff) * 0x10000;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  return uVar1 >> 1 & 0x55555555 | (uVar1 & 0x55555555) << 1;
}

