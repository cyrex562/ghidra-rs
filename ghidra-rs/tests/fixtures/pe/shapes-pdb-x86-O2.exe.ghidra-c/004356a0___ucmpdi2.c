
int __cdecl __ucmpdi2(ulong64 param_1,ulong64 param_2)

{
  return (char)((param_2._4_4_ < param_1._4_4_ ||
                param_2._4_4_ - param_1._4_4_ < (uint)((uint)param_2 < (uint)param_1)) -
               (param_1._4_4_ < param_2._4_4_ ||
               param_1._4_4_ - param_2._4_4_ < (uint)((uint)param_1 < (uint)param_2))) + 1;
}

