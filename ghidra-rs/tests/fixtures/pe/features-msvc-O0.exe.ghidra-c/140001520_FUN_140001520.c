
double FUN_140001520(double param_1)

{
  int local_28;
  double local_20;
  double local_18;
  
  if (param_1 <= 1.0) {
    local_18 = 1.0;
  }
  else {
    local_18 = param_1 / 2.0;
  }
  local_20 = local_18;
  for (local_28 = 0; local_28 < 0xc; local_28 = local_28 + 1) {
    local_20 = (local_20 + param_1 / local_20) * 0.5;
  }
  return local_20;
}

