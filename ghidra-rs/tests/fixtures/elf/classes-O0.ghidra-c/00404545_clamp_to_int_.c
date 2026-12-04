
/* int clamp_to<int>(int, int, int) */

int clamp_to<int>(int param_1,int param_2,int param_3)

{
  if (param_1 < param_2) {
    param_3 = param_2;
  }
  else if (param_1 <= param_3) {
    param_3 = param_1;
  }
  return param_3;
}

