
i32 __mulosi4(i32 a,i32 b,c_int *overflow)

{
  int in_register_00000018;
  
  *overflow = 0;
  if (((in_register_00000018 < 0) && (b == -0x80000000)) ||
     ((ulonglong)((longlong)a * (longlong)b) >> 0x20 != (longlong)(a * b >> 0x1f))) {
    *overflow = 1;
  }
  return a * b;
}

