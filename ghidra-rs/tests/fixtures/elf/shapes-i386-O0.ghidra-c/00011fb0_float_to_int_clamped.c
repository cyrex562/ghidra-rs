
int float_to_int_clamped(double param_1)

{
  int local_8;
  
  if (param_1 <= 1000.0) {
    if (-1000.0 <= param_1) {
      local_8 = (int)param_1;
    }
    else {
      local_8 = -1000;
    }
  }
  else {
    local_8 = 1000;
  }
  return local_8;
}

