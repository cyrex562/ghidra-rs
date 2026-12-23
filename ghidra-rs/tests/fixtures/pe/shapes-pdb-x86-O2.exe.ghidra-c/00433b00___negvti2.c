
undefined1 __cdecl __negvti2(ulong128 *param_1,ulong128 param_2)

{
  uint uVar1;
  code *pcVar2;
  int in_stack_00000008;
  
  if ((param_2._8_4_ == -0x80000000 && (int)param_2 == 0) &&
      (in_stack_00000008 == 0 && param_2._4_4_ == 0)) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  uVar1 = (uint)((int)param_2 != 0 || (uint)-(int)param_2 < (uint)(in_stack_00000008 != 0));
  *(int *)param_1 = -in_stack_00000008;
  *(uint *)((int)param_1 + 4) = -(int)param_2 - (uint)(in_stack_00000008 != 0);
  *(uint *)((int)param_1 + 8) = -param_2._4_4_ - uVar1;
  *(uint *)((int)param_1 + 0xc) =
       -(uint)(param_2._4_4_ != 0 || (uint)-param_2._4_4_ < uVar1) - param_2._8_4_;
  return (char)param_1;
}

