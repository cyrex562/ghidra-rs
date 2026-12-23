
int float_to_int_clamped(double d)

{
  int local_4;
  
  if (d <= 1000.0) {
    if (-1000.0 <= d) {
      local_4 = (int)d;
    }
    else {
      local_4 = -1000;
    }
  }
  else {
    local_4 = 1000;
  }
  return local_4;
}

