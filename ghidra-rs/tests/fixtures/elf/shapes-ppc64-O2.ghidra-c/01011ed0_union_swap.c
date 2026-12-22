
ulong union_swap(ulong param_1)

{
  return (param_1 & 0xff) << 0x18 |
         (param_1 & 0xffffffff) >> 8 & 0xff00 |
         (param_1 & 0xff00) << 8 | (param_1 & 0xffffffff) >> 0x18;
}

