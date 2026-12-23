
compiler_rt_comparef_Order __cdecl __getf2(float16 param_1,float16 param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  compiler_rt_comparef_Order *pcVar4;
  undefined1 auVar5 [16];
  
  uVar2 = param_2._12_4_ & 0x7fffffff;
  uVar1 = param_1._12_4_ & 0x7fffffff;
  iVar3 = -(uint)(0x7fff0000 < uVar1 ||
                 0x7fff0000 - uVar1 <
                 (uint)(param_1._8_4_ != 0 ||
                       -param_1._8_4_ <
                       (uint)(param_1._4_4_ != 0 || -param_1._4_4_ < (uint)(param_1._0_4_ != 0))));
  auVar5._12_4_ = iVar3;
  auVar5._8_4_ = iVar3;
  iVar3 = -(uint)(0x7fff0000 < uVar2 ||
                 0x7fff0000 - uVar2 <
                 (uint)(param_2._8_4_ != 0 ||
                       -param_2._8_4_ <
                       (uint)(param_2._4_4_ != 0 || -param_2._4_4_ < (uint)(param_2._0_4_ != 0))));
  auVar5._4_4_ = iVar3;
  auVar5._0_4_ = iVar3;
  iVar3 = movmskpd(iVar3,auVar5);
  pcVar4 = &DAT_0043f428;
  if (iVar3 == 0) {
    if (((param_2._8_4_ == 0 && param_1._8_4_ == 0) && (param_2._0_4_ == 0 && param_1._0_4_ == 0))
        && ((uVar2 == 0 && uVar1 == 0) && (param_2._4_4_ == 0 && param_1._4_4_ == 0))) {
      pcVar4 = &DAT_0043f430;
    }
    else {
      if ((int)(param_2._12_4_ & param_1._12_4_) < 0) {
        uVar1 = (uint)(param_2._8_4_ < param_1._8_4_ ||
                      param_2._8_4_ - param_1._8_4_ <
                      (uint)(param_2._4_4_ < param_1._4_4_ ||
                            param_2._4_4_ - param_1._4_4_ < (uint)(param_2._0_4_ < param_1._0_4_)));
        pcVar4 = &DAT_0043f438;
        if ((SBORROW4(param_2._12_4_,param_1._12_4_) !=
            SBORROW4(param_2._12_4_ - param_1._12_4_,uVar1)) !=
            (int)((param_2._12_4_ - param_1._12_4_) - uVar1) < 0) goto LAB_0042a929;
      }
      else {
        uVar1 = (uint)(param_1._8_4_ < param_2._8_4_ ||
                      param_1._8_4_ - param_2._8_4_ <
                      (uint)(param_1._4_4_ < param_2._4_4_ ||
                            param_1._4_4_ - param_2._4_4_ < (uint)(param_1._0_4_ < param_2._0_4_)));
        pcVar4 = &DAT_0043f438;
        if ((SBORROW4(param_1._12_4_,param_2._12_4_) !=
            SBORROW4(param_1._12_4_ - param_2._12_4_,uVar1)) !=
            (int)((param_1._12_4_ - param_2._12_4_) - uVar1) < 0) goto LAB_0042a929;
      }
      pcVar4 = &DAT_0043f440;
      if ((param_1._12_4_ == param_2._12_4_ && param_1._4_4_ == param_2._4_4_) &&
          (param_1._8_4_ == param_2._8_4_ && param_1._0_4_ == param_2._0_4_)) {
        pcVar4 = &DAT_0043f430;
      }
    }
  }
LAB_0042a929:
  return -(uint)((pcVar4[1] & gt) == eq) | *pcVar4;
}

