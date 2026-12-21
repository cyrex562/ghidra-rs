
int _float_to_int_clamped(double param_1)

{
  int local_c;
  
  if (param_1 <= 1000.0) {
    if (-1000.0 <= param_1) {
      local_c = (int)param_1;
    }
    else {
      local_c = -1000;
    }
  }
  else {
    local_c = 1000;
  }
  return local_c;
}

