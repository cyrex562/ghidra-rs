
compiler_rt_comparef_Order __cdecl __cmpxf2(float10 param_1,float10 param_2)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  uint uVar3;
  uint in_stack_00000010;
  
  uVar2 = (uint)param_1._8_2_;
  cVar1 = gt;
  if ((param_1._4_4_ == 0x80000000 && param_1._0_4_ == 0 || (~uVar2 & 0x7fff) != 0) &&
     (uVar3 = (uint)param_2._4_2_,
     (~uVar3 & 0x7fff) != 0 || param_2._0_4_ == 0x80000000 && in_stack_00000010 == 0)) {
    cVar1 = eq;
    if (((param_1._4_4_ != 0 || param_2._0_4_ != 0) ||
         ((param_1._0_4_ != 0 || in_stack_00000010 != 0) ||
         ((param_2._4_2_ | param_1._8_2_) & 0x7fff) != 0)) &&
       ((param_1._4_4_ != param_2._0_4_ || param_1._0_4_ != in_stack_00000010) ||
        param_1._8_2_ != param_2._4_2_)) {
      if ((param_1._8_2_ & 0x8000) == (param_2._4_2_ & 0x8000)) {
        cVar1 = -(uint)(((param_1._8_2_ & 0x8000) != 0) !=
                       (uVar2 < uVar3 ||
                       uVar2 - uVar3 <
                       (uint)(param_1._4_4_ < param_2._0_4_ ||
                             param_1._4_4_ - param_2._0_4_ <
                             (uint)(param_1._0_4_ < in_stack_00000010)))) | gt;
      }
      else {
        cVar1 = (uint)((short)param_2._4_2_ <= (short)param_1._8_2_) * 2 - gt;
      }
    }
  }
  return cVar1;
}

