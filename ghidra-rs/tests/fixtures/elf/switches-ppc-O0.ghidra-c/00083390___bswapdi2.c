
u64 __bswapdi2(u64 a)

{
  ulonglong in_r3;
  ulonglong in_r4;
  
  return CONCAT44((int)((in_r4 & 0xff) << 0x18 |
                       (in_r4 & 0xffffffff) >> 8 & 0xff00 |
                       (in_r4 & 0xff00) << 8 | (in_r4 & 0xffffffff) >> 0x18),
                  (int)((in_r3 & 0xff) << 0x18 |
                       (in_r3 & 0xffffffff) >> 8 & 0xff00 |
                       (in_r3 & 0xff00) << 8 | (in_r3 & 0xffffffff) >> 0x18));
}

