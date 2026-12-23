
int __cdecl __ucmpsi2(uint param_1,uint param_2)

{
  return (char)((param_2 < param_1) - (param_1 < param_2)) + 1;
}

