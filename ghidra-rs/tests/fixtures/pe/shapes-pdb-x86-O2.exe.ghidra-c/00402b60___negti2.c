
undefined1 __cdecl __negti2(ulong128 *param_1,ulong128 param_2)

{
  uint uVar1;
  int in_stack_00000008;
  
  *(int *)param_1 = -in_stack_00000008;
  uVar1 = (uint)((int)param_2 != 0 || (uint)-(int)param_2 < (uint)(in_stack_00000008 != 0));
  *(uint *)((int)param_1 + 4) = -(int)param_2 - (uint)(in_stack_00000008 != 0);
  *(uint *)((int)param_1 + 8) = -param_2._4_4_ - uVar1;
  *(uint *)((int)param_1 + 0xc) =
       (-(uint)(param_2._4_4_ != 0) - param_2._8_4_) - (uint)((uint)-param_2._4_4_ < uVar1);
  return (char)param_1;
}

