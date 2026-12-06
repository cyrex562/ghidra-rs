
double FUN_140001490(double param_1)

{
  double local_28;
  int local_1c;
  double local_18;
  
  if (param_1 <= 1.0) {
    local_28 = 1.0;
  }
  else {
    local_28 = param_1 / 2.0;
  }
  local_18 = local_28;
  for (local_1c = 0; local_1c < 0xc; local_1c = local_1c + 1) {
    local_18 = (local_18 + param_1 / local_18) * 0.5;
  }
  return local_18;
}

