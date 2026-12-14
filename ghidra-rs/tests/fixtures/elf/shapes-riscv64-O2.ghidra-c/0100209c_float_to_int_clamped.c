
long float_to_int_clamped(double param_1)

{
  long lVar1;
  
  gp = &__global_pointer_;
  if (param_1 <= 1000.0) {
    if (-1000.0 <= param_1) {
      lVar1 = (long)(int)param_1;
    }
    else {
      lVar1 = -1000;
    }
  }
  else {
    lVar1 = 1000;
  }
  return lVar1;
}

