
undefined * month_of(int param_1)

{
  undefined *local_10;
  
  if ((param_1 < 1) || (0xc < param_1)) {
    local_10 = &DAT_01000822;
  }
  else {
    local_10 = (&month_name)[param_1 + -1];
  }
  return local_10;
}

