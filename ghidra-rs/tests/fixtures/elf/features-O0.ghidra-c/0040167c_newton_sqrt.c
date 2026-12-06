
double newton_sqrt(double param_1)

{
  int local_14;
  double local_10;
  
  if (param_1 <= 1.0) {
    local_10 = 1.0;
  }
  else {
    local_10 = param_1 / 2.0;
  }
  for (local_14 = 0; local_14 < 0xc; local_14 = local_14 + 1) {
    local_10 = (param_1 / local_10 + local_10) * 0.5;
  }
  return local_10;
}

