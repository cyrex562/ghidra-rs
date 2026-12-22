
int union_swap(ulong param_1)

{
  return (((uint)((param_1 >> 0x10 & 0xff) << 0x18) | (uint)((param_1 >> 0x18 & 0xff) << 0x10)) >>
         0x10) + ((uint)((param_1 & 0xff) << 8) | (uint)(param_1 >> 8) & 0xff) * 0x10000;
}

