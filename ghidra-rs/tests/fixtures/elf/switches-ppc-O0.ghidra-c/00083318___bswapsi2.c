
u32 __bswapsi2(u32 a)

{
  return a << 0x18 | a >> 8 & 0xff00 | (a & 0xff00) << 8 | a >> 0x18;
}

