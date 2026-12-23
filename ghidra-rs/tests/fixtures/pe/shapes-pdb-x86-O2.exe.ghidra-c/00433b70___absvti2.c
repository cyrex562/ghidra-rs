
undefined1 __cdecl __absvti2(ulong128 *param_1,ulong128 param_2)

{
  uint uVar1;
  code *pcVar2;
  uint uVar3;
  uint uVar4;
  uint in_stack_00000008;
  
  uVar3 = param_2._8_4_ >> 0x1f;
  uVar1 = (uint)(CARRY4((uint)param_2,uVar3) ||
                CARRY4((uint)param_2 + uVar3,(uint)CARRY4(in_stack_00000008,uVar3)));
  uVar4 = param_2._8_4_ + uVar3 +
          (uint)(CARRY4(param_2._4_4_,uVar3) || CARRY4(param_2._4_4_ + uVar3,uVar1)) ^ uVar3;
  if ((int)uVar4 < 0) {
                    /* WARNING: Does not return */
    pcVar2 = (code *)invalidInstructionException();
    (*pcVar2)();
  }
  *(uint *)param_1 = in_stack_00000008 + uVar3 ^ uVar3;
  *(uint *)((int)param_1 + 4) =
       (uint)param_2 + uVar3 + (uint)CARRY4(in_stack_00000008,uVar3) ^ uVar3;
  *(uint *)((int)param_1 + 8) = param_2._4_4_ + uVar3 + uVar1 ^ uVar3;
  *(uint *)((int)param_1 + 0xc) = uVar4;
  return (char)param_1;
}

