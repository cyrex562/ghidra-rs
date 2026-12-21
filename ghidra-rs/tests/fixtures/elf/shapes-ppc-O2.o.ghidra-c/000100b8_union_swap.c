
uint union_swap(void)

{
  ulonglong in_r3;
  
  return (uint)((in_r3 & 0xffffffff) << 0x18) |
         (uint)(in_r3 >> 8) & 0xff00 |
         (uint)((in_r3 & 0xffffffff) << 8) & 0xff00ff | (uint)(in_r3 >> 0x18) & 0xff;
}

