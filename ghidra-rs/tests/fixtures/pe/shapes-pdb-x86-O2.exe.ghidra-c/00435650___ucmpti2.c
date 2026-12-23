
int __cdecl __ucmpti2(ulong128 param_1,ulong128 param_2)

{
  return (char)((param_2._12_4_ < param_1._12_4_ ||
                param_2._12_4_ - param_1._12_4_ <
                (uint)(param_2._8_4_ < param_1._8_4_ ||
                      param_2._8_4_ - param_1._8_4_ <
                      (uint)(param_2._4_4_ < param_1._4_4_ ||
                            param_2._4_4_ - param_1._4_4_ < (uint)((uint)param_2 < (uint)param_1))))
               - (param_1._12_4_ < param_2._12_4_ ||
                 param_1._12_4_ - param_2._12_4_ <
                 (uint)(param_1._8_4_ < param_2._8_4_ ||
                       param_1._8_4_ - param_2._8_4_ <
                       (uint)(param_1._4_4_ < param_2._4_4_ ||
                             param_1._4_4_ - param_2._4_4_ < (uint)((uint)param_1 < (uint)param_2)))
                 )) + 1;
}

