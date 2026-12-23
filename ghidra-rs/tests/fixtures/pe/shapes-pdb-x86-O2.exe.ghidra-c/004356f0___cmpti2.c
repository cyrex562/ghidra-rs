
int __cdecl __cmpti2(ulong128 param_1,ulong128 param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (uint)(param_1._8_4_ < param_2._8_4_ ||
                param_1._8_4_ - param_2._8_4_ <
                (uint)(param_1._4_4_ < param_2._4_4_ ||
                      param_1._4_4_ - param_2._4_4_ < (uint)((uint)param_1 < (uint)param_2)));
  uVar2 = (uint)(param_2._8_4_ < param_1._8_4_ ||
                param_2._8_4_ - param_1._8_4_ <
                (uint)(param_2._4_4_ < param_1._4_4_ ||
                      param_2._4_4_ - param_1._4_4_ < (uint)((uint)param_2 < (uint)param_1)));
  return (char)(((SBORROW4(param_2._12_4_,param_1._12_4_) !=
                 SBORROW4(param_2._12_4_ - param_1._12_4_,uVar2)) !=
                (int)((param_2._12_4_ - param_1._12_4_) - uVar2) < 0) -
               ((SBORROW4(param_1._12_4_,param_2._12_4_) !=
                SBORROW4(param_1._12_4_ - param_2._12_4_,uVar1)) !=
               (int)((param_1._12_4_ - param_2._12_4_) - uVar1) < 0)) + 1;
}

