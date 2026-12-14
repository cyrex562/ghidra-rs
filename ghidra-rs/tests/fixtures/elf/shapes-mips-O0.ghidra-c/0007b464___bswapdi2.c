
u64 __bswapdi2(u64 a)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (uint)(a >> 0x20);
  uVar1 = (uint)a;
  return CONCAT44((((uVar1 >> 0x10) << 0x18 | (uVar1 >> 0x18) << 0x10) >> 0x10) +
                  ((int)(a & 0xff000000ff) << 8 | uVar1 >> 8 & 0xff) * 0x10000,
                  (((uVar2 >> 0x10) << 0x18 | (uVar2 >> 0x18) << 0x10) >> 0x10) +
                  ((int)((a & 0xff000000ff) >> 0x20) << 8 | uVar2 >> 8 & 0xff) * 0x10000);
}

