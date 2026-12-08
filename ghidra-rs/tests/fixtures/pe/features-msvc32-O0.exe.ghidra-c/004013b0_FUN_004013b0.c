
float10 __cdecl FUN_004013b0(double param_1)

{
  double local_18;
  double local_10;
  int local_8;
  
  if (param_1 <= 1.0) {
    local_18 = 1.0;
  }
  else {
    local_18 = param_1 / 2.0;
  }
  local_10 = local_18;
  for (local_8 = 0; local_8 < 0xc; local_8 = local_8 + 1) {
    local_10 = (param_1 / local_10 + local_10) * 0.5;
  }
  return (float10)local_10;
}

