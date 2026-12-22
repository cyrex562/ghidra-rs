
long float_to_int_clamped(double param_1)

{
  long lVar1;
  
  lVar1 = 1000;
  if (param_1 <= _point_dist2) {
    if (_point_dist2 <= param_1) {
      lVar1 = (long)(int)param_1;
    }
    else {
      lVar1 = -1000;
    }
  }
  return lVar1;
}

