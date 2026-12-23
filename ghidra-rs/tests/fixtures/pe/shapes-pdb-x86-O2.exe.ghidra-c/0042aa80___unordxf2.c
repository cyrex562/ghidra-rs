
int __cdecl __unordxf2(float10 param_1,float10 param_2)

{
  bool bVar1;
  int in_stack_00000010;
  
  bVar1 = true;
  if ((param_1._8_2_ & 0x7fff) < 0x8000 &&
      (uint)(0x80000000 < param_1._4_4_ || 0x80000000 - param_1._4_4_ < (uint)(param_1._0_4_ != 0))
      <= 0x7fff - (param_1._8_2_ & 0x7fff)) {
    bVar1 = 0x7fff < (param_2._4_2_ & 0x7fff) ||
            0x7fff - (param_2._4_2_ & 0x7fff) <
            (uint)(0x80000000 < param_2._0_4_ ||
                  0x80000000 - param_2._0_4_ < (uint)(in_stack_00000010 != 0));
  }
  return (uint)bVar1;
}

