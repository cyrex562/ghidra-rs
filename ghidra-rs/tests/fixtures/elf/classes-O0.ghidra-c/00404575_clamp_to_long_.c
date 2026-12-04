
/* long clamp_to<long>(long, long, long) */

long clamp_to<long>(long param_1,long param_2,long param_3)

{
  if (param_1 < param_2) {
    param_3 = param_2;
  }
  else if (param_1 <= param_3) {
    param_3 = param_1;
  }
  return param_3;
}

