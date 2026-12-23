
int __cdecl __unorddf2(double param_1,double param_2)

{
  return (uint)((0x7ff00000 < (param_2._4_4_ & 0x7fffffff) ||
                0x7ff00000 - (param_2._4_4_ & 0x7fffffff) < (uint)(param_2._0_4_ != 0)) ||
               (0x7ff00000 < (param_1._4_4_ & 0x7fffffff) ||
               0x7ff00000 - (param_1._4_4_ & 0x7fffffff) < (uint)(param_1._0_4_ != 0)));
}

