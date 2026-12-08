
float FUN_1400014c0(float param_1,float param_2,float param_3)

{
  if (param_1 < param_2) {
    return param_2;
  }
  if (param_1 <= param_3) {
    param_3 = param_1;
  }
  return param_3;
}

