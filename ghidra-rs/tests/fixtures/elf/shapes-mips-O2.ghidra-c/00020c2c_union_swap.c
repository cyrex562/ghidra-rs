
int union_swap(uint param_1)

{
  return (((param_1 >> 0x10) << 0x18 | (param_1 >> 0x18) << 0x10) >> 0x10) +
         ((param_1 & 0xff) << 8 | param_1 >> 8 & 0xff) * 0x10000;
}

