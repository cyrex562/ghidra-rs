
int __cdecl __unordtf2(float16 param_1,float16 param_2)

{
  int iVar1;
  undefined1 auVar2 [16];
  
  iVar1 = -(uint)(0x7fff0000 < (param_1._12_4_ & 0x7fffffff) ||
                 0x7fff0000 - (param_1._12_4_ & 0x7fffffff) <
                 (uint)(param_1._8_4_ != 0 ||
                       (uint)-param_1._8_4_ <
                       (uint)(param_1._4_4_ != 0 ||
                             (uint)-param_1._4_4_ < (uint)(param_1._0_4_ != 0))));
  auVar2._12_4_ = iVar1;
  auVar2._8_4_ = iVar1;
  iVar1 = -(uint)(0x7fff0000 < (param_2._12_4_ & 0x7fffffff) ||
                 0x7fff0000 - (param_2._12_4_ & 0x7fffffff) <
                 (uint)(param_2._8_4_ != 0 ||
                       (uint)-param_2._8_4_ <
                       (uint)(param_2._4_4_ != 0 ||
                             (uint)-param_2._4_4_ < (uint)(param_2._0_4_ != 0))));
  auVar2._4_4_ = iVar1;
  auVar2._0_4_ = iVar1;
  iVar1 = movmskpd(iVar1,auVar2);
  return (uint)(iVar1 != 0);
}

