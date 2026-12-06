
undefined * month_of(int param_1)

{
  undefined *puVar1;
  
  if ((param_1 < 1) || (0xc < param_1)) {
    puVar1 = &DAT_004040d3;
  }
  else {
    puVar1 = (&month_name)[param_1 + -1];
  }
  return puVar1;
}

