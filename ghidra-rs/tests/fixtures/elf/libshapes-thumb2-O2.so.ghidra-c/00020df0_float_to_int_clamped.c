
undefined4 float_to_int_clamped(undefined4 param_1,undefined4 param_2)

{
  if ((double)CONCAT44(param_2,param_1) != 1000.0 && 1000.0 <= (double)CONCAT44(param_2,param_1)) {
    return 1000;
  }
  if (-1000.0 <= (double)CONCAT44(param_2,param_1)) {
    return (int)(longlong)(double)CONCAT44(param_2,param_1);
  }
  return 0xfffffc18;
}

