
i32 __mulosi4(i32 a,i32 b,c_int *overflow)

{
  *overflow = 0;
  if (((a < 0) && (b == -0x80000000)) ||
     ((int)((ulonglong)((longlong)a * (longlong)b) >> 0x20) != a * b >> 0x1f)) {
    *overflow = 1;
  }
  return a * b;
}

