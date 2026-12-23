
longdouble float_bits_sum(uint param_1,undefined4 param_2)

{
  return (longdouble)((double)(param_1 & 0xff) + -(double)CONCAT44(param_2,param_1));
}

