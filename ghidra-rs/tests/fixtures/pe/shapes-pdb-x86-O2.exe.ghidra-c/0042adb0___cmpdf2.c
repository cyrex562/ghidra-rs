
compiler_rt_comparef_Order __cdecl __cmpdf2(double param_1,double param_2)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_comparef_Order *pcVar2;
  
  pcVar2 = &DAT_0043f428;
  if (((param_2._4_4_ & 0x7fffffff) < 0x7ff00001 &&
      (uint)(param_2._0_4_ != 0) <= 0x7ff00000 - (param_2._4_4_ & 0x7fffffff)) &&
      ((param_1._4_4_ & 0x7fffffff) < 0x7ff00001 &&
      (uint)(param_1._0_4_ != 0) <= 0x7ff00000 - (param_1._4_4_ & 0x7fffffff))) {
    if ((((ulonglong)param_2 & 0x7fffffff00000000) == 0 &&
        ((ulonglong)param_1 & 0x7fffffff00000000) == 0) &&
        (param_2._0_4_ == 0 && param_1._0_4_ == 0)) {
      pcVar2 = &DAT_0043f430;
    }
    else {
      if ((int)(param_2._4_4_ & param_1._4_4_) < 0) {
        pcVar2 = &DAT_0043f438;
        if ((SBORROW4(param_2._4_4_,param_1._4_4_) !=
            SBORROW4(param_2._4_4_ - param_1._4_4_,(uint)(param_2._0_4_ < param_1._0_4_))) !=
            (int)((param_2._4_4_ - param_1._4_4_) - (uint)(param_2._0_4_ < param_1._0_4_)) < 0)
        goto LAB_0042ae3f;
      }
      else {
        pcVar2 = &DAT_0043f438;
        if ((SBORROW4(param_1._4_4_,param_2._4_4_) !=
            SBORROW4(param_1._4_4_ - param_2._4_4_,(uint)(param_1._0_4_ < param_2._0_4_))) !=
            (int)((param_1._4_4_ - param_2._4_4_) - (uint)(param_1._0_4_ < param_2._0_4_)) < 0)
        goto LAB_0042ae3f;
      }
      pcVar2 = &DAT_0043f440;
      if (param_1 == param_2) {
        pcVar2 = &DAT_0043f430;
      }
    }
  }
LAB_0042ae3f:
  cVar1 = gt;
  if ((pcVar2[1] & gt) != eq) {
    cVar1 = *pcVar2;
  }
  return cVar1;
}

