
ulong classify(ulong param_1)

{
  return (ulong)(param_1 < 7) * (long)((int)param_1 * 0xb + 10) | -(ulong)(param_1 >= 7);
}

