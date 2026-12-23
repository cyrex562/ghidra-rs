
int __cdecl __ucmpdi2(ulong64 param_1,ulong64 param_2)

{
  return (char)((param_2 < param_1) - (param_1 < param_2)) + 1;
}

