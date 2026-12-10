
undefined1  [16] newton_sqrt(double param_1)

{
  undefined1 auVar1 [16];
  double local_20;
  int local_14;
  double local_10;
  
  if (param_1 <= 1.0) {
    local_20 = 1.0;
  }
  else {
    local_20 = param_1 / 2.0;
  }
  local_10 = local_20;
  for (local_14 = 0; local_14 < 0xc; local_14 = local_14 + 1) {
    local_10 = (local_10 + param_1 / local_10) * 0.5;
  }
  auVar1._8_8_ = 0;
  auVar1._0_8_ = local_10;
  return auVar1;
}

