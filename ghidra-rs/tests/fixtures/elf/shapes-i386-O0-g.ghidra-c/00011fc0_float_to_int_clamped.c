
/* WARNING: Unknown calling convention */

int float_to_int_clamped(double d)

{
  int local_8;
  
  if (d <= 1000.0) {
    if (-1000.0 <= d) {
      local_8 = (int)d;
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

