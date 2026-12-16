
int float_to_int_clamped(void)

{
  double in_f1;
  int local_8;
  
  if (in_f1 <= 1000.0) {
    if (-1000.0 <= in_f1) {
      local_8 = (int)in_f1;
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

