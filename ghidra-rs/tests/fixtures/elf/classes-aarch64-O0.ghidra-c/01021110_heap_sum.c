
/* heap_sum(int) */

int heap_sum(int param_1)

{
  undefined1 auVar1 [16];
  void *ptr;
  size_t size;
  int local_2c;
  int local_28;
  int local_24;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = (long)param_1;
  size = (long)param_1 * 4;
  if (SUB168(auVar1 * ZEXT816(4),8) != 0) {
    size = 0xffffffffffffffff;
  }
  ptr = operator_new__(size);
  for (local_24 = 0; local_24 < param_1; local_24 = local_24 + 1) {
    *(int *)((long)ptr + (long)local_24 * 4) = local_24 * local_24;
  }
  local_28 = 0;
  for (local_2c = 0; local_2c < param_1; local_2c = local_2c + 1) {
    local_28 = local_28 + *(int *)((long)ptr + (long)local_2c * 4);
  }
  if (ptr != (void *)0x0) {
    operator_delete__(ptr);
  }
  return local_28;
}

