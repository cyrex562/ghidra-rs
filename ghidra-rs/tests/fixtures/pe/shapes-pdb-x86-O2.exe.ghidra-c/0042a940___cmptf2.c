
compiler_rt_comparef_Order __cdecl __cmptf2(float16 param_1,float16 param_2)

{
  uint uVar1;
  uint uVar2;
  compiler_rt_comparef_Order cVar3;
  uint uVar4;
  compiler_rt_comparef_Order *pcVar5;
  int iVar6;
  undefined1 auVar7 [16];
  
  uVar4 = param_2._12_4_ & 0x7fffffff;
  uVar2 = param_1._12_4_ & 0x7fffffff;
  iVar6 = -(uint)(0x7fff0000 < uVar2 ||
                 0x7fff0000 - uVar2 <
                 (uint)(param_1._8_4_ != 0 ||
                       -param_1._8_4_ <
                       (uint)(param_1._4_4_ != 0 || -param_1._4_4_ < (uint)(param_1._0_4_ != 0))));
  auVar7._12_4_ = iVar6;
  auVar7._8_4_ = iVar6;
  uVar1 = (uint)(param_2._8_4_ != 0 ||
                -param_2._8_4_ <
                (uint)(param_2._4_4_ != 0 || -param_2._4_4_ < (uint)(param_2._0_4_ != 0)));
  iVar6 = -(uint)(0x7fff0000 < uVar4 || 0x7fff0000 - uVar4 < uVar1);
  pcVar5 = &DAT_0043f428;
  auVar7._4_4_ = iVar6;
  auVar7._0_4_ = iVar6;
  iVar6 = movmskpd((0x7fff0000 - uVar4) - uVar1,auVar7);
  if (iVar6 == 0) {
    if (((param_2._8_4_ == 0 && param_1._8_4_ == 0) && (param_2._0_4_ == 0 && param_1._0_4_ == 0))
        && ((uVar4 == 0 && uVar2 == 0) && (param_2._4_4_ == 0 && param_1._4_4_ == 0))) {
      pcVar5 = &DAT_0043f430;
    }
    else {
      if ((int)(param_2._12_4_ & param_1._12_4_) < 0) {
        uVar1 = (uint)(param_2._8_4_ < param_1._8_4_ ||
                      param_2._8_4_ - param_1._8_4_ <
                      (uint)(param_2._4_4_ < param_1._4_4_ ||
                            param_2._4_4_ - param_1._4_4_ < (uint)(param_2._0_4_ < param_1._0_4_)));
        pcVar5 = &DAT_0043f438;
        if ((SBORROW4(param_2._12_4_,param_1._12_4_) !=
            SBORROW4(param_2._12_4_ - param_1._12_4_,uVar1)) !=
            (int)((param_2._12_4_ - param_1._12_4_) - uVar1) < 0) goto LAB_0042aa61;
      }
      else {
        uVar1 = (uint)(param_1._8_4_ < param_2._8_4_ ||
                      param_1._8_4_ - param_2._8_4_ <
                      (uint)(param_1._4_4_ < param_2._4_4_ ||
                            param_1._4_4_ - param_2._4_4_ < (uint)(param_1._0_4_ < param_2._0_4_)));
        pcVar5 = &DAT_0043f438;
        if ((SBORROW4(param_1._12_4_,param_2._12_4_) !=
            SBORROW4(param_1._12_4_ - param_2._12_4_,uVar1)) !=
            (int)((param_1._12_4_ - param_2._12_4_) - uVar1) < 0) goto LAB_0042aa61;
      }
      pcVar5 = &DAT_0043f440;
      if ((param_1._12_4_ == param_2._12_4_ && param_1._4_4_ == param_2._4_4_) &&
          (param_1._8_4_ == param_2._8_4_ && param_1._0_4_ == param_2._0_4_)) {
        pcVar5 = &DAT_0043f430;
      }
    }
  }
LAB_0042aa61:
  cVar3 = gt;
  if ((pcVar5[1] & gt) != eq) {
    cVar3 = *pcVar5;
  }
  return cVar3;
}

