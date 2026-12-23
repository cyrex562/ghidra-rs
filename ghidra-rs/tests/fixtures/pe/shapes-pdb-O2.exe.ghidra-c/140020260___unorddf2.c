
long64 __cdecl __unorddf2(double param_1,double param_2)

{
  return (ulonglong)
         (0x7ff0000000000000 < (ulonglong)ABS(param_2) ||
         0x7ff0000000000000 < (ulonglong)ABS(param_1));
}

