
int __cdecl __cmpdi2(long64 param_1,long64 param_2)

{
  return (char)((param_2 < param_1) - (param_1 < param_2)) + 1;
}

