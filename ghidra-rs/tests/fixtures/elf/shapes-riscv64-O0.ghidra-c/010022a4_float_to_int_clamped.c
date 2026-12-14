
long float_to_int_clamped(double param_1)

{
  int local_14;
  
  gp = &__global_pointer_;
  if (param_1 <= 1000.0) {
    if (-1000.0 <= param_1) {
      local_14 = (int)param_1;
    }
    else {
      local_14 = -1000;
    }
  }
  else {
    local_14 = 1000;
  }
  return (long)local_14;
}

