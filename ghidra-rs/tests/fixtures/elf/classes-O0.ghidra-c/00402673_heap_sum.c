
/* heap_sum(int) */

int heap_sum(int param_1)

{
  int local_1c;
  int local_18;
  int local_14;
  void *local_10;
  
  if (0x1ffffffffffffffe < (ulong)(long)param_1) {
    __cxa_throw_bad_array_new_length();
    goto LAB_004026b4;
  }
  local_10 = operator_new__((long)param_1 << 2);
  for (local_1c = 0; local_1c < param_1; local_1c = local_1c + 1) {
LAB_004026b4:
    *(int *)((long)local_1c * 4 + (long)local_10) = local_1c * local_1c;
  }
  local_18 = 0;
  for (local_14 = 0; local_14 < param_1; local_14 = local_14 + 1) {
    local_18 = local_18 + *(int *)((long)local_10 + (long)local_14 * 4);
  }
  if (local_10 != (void *)0x0) {
    operator_delete__(local_10);
  }
  return local_18;
}

