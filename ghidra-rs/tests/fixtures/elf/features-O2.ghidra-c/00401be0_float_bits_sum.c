
double float_bits_sum(undefined8 param_1)

{
  return (double)((uint)param_1 & 0xff) +
         (double)CONCAT44((int)((ulong)param_1 >> 0x20) + -0x80000000,(uint)param_1);
}

