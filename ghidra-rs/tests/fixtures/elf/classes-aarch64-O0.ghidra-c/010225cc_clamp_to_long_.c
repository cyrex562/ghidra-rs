
/* long clamp_to<long>(long, long, long) */

long clamp_to<long>(long param_1,long param_2,long param_3)

{
  long local_28;
  long local_20;
  
  if (param_1 < param_2) {
    local_20 = param_2;
  }
  else {
    if (param_3 < param_1) {
      local_28 = param_3;
    }
    else {
      local_28 = param_1;
    }
    local_20 = local_28;
  }
  return local_20;
}

