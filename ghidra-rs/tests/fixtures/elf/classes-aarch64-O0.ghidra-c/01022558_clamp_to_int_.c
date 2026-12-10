
/* int clamp_to<int>(int, int, int) */

int clamp_to<int>(int param_1,int param_2,int param_3)

{
  int local_14;
  int local_10;
  
  if (param_1 < param_2) {
    local_10 = param_2;
  }
  else {
    if (param_3 < param_1) {
      local_14 = param_3;
    }
    else {
      local_14 = param_1;
    }
    local_10 = local_14;
  }
  return local_10;
}

