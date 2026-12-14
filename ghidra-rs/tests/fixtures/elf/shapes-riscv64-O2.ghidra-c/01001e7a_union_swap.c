
ulong union_swap(ulong param_1)

{
  gp = &__global_pointer_;
  return (long)(int)((uint)param_1 << 0x18) | (param_1 & 0xff00) << 8 |
         param_1 >> 8 & 0xff00 | (long)(int)((uint)param_1 >> 0x18);
}

