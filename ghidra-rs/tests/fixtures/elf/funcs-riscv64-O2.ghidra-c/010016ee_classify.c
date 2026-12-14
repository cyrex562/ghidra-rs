
ulong classify(ulong param_1)

{
  gp = &__global_pointer_;
  return (long)((int)param_1 * 0xb + 10) | (ulong)(param_1 < 7) - 1;
}

