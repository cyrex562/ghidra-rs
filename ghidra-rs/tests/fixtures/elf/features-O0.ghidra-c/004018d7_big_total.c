
double big_total(void)

{
  int in_stack_00000008;
  undefined1 uStack0000000000000010;
  long in_stack_00000040;
  int local_14;
  double local_10;
  
  local_10 = 0.0;
  for (local_14 = 0; local_14 < 4; local_14 = local_14 + 1) {
    local_10 = *(double *)(&uStack0000000000000010 + (long)local_14 * 8) + local_10;
  }
  return (double)in_stack_00000008 + (double)in_stack_00000040 + local_10;
}

