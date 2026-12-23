
int heap_sum(int n)

{
  int n_local;
  int i;
  int total;
  int i_1;
  int *buf;
  
  if (0x1ffffffffffffffe < (ulong)(long)n) {
    __cxa_throw_bad_array_new_length();
    goto LAB_004026b4;
  }
  buf = operator_new__((long)n << 2);
  for (i = 0; i < n; i = i + 1) {
LAB_004026b4:
    buf[i] = i * i;
  }
  total = 0;
  for (i_1 = 0; i_1 < n; i_1 = i_1 + 1) {
    total = total + buf[i_1];
  }
  if (buf != (int *)0x0) {
    operator_delete__(buf);
  }
  return total;
}

