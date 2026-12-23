
int __cdecl __cmpdi2(long64 param_1,long64 param_2)

{
  return (char)(((SBORROW4(param_2._4_4_,param_1._4_4_) !=
                 SBORROW4(param_2._4_4_ - param_1._4_4_,(uint)((uint)param_2 < (uint)param_1))) !=
                (int)((param_2._4_4_ - param_1._4_4_) - (uint)((uint)param_2 < (uint)param_1)) < 0)
               - ((SBORROW4(param_1._4_4_,param_2._4_4_) !=
                  SBORROW4(param_1._4_4_ - param_2._4_4_,(uint)((uint)param_1 < (uint)param_2))) !=
                 (int)((param_1._4_4_ - param_2._4_4_) - (uint)((uint)param_1 < (uint)param_2)) < 0)
               ) + 1;
}

