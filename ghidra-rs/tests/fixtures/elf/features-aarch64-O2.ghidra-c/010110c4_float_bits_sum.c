
undefined1  [16] float_bits_sum(double param_1)

{
  undefined1 auVar1 [16];
  
  auVar1._0_8_ = (double)((ulong)param_1 & 0xff) - param_1;
  auVar1._8_8_ = 0;
  return auVar1;
}

