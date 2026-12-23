
undefined1 __cdecl __bitreverseti2(ulong128 *param_1,ulong128 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint in_stack_00000008;
  
  uVar4 = (in_stack_00000008 >> 1 & 0x55555555) + (in_stack_00000008 & 0xd5555555) * 2;
  uVar3 = ((uint)param_2 >> 1 & 0x55555555) + ((uint)param_2 & 0xd5555555) * 2;
  uVar2 = (param_2._4_4_ >> 1 & 0x55555555) + (param_2._4_4_ & 0xd5555555) * 2;
  uVar1 = (param_2._8_4_ >> 1 & 0x55555555) + (param_2._8_4_ & 0xd5555555) * 2;
  uVar1 = (uVar1 >> 2 & 0x33333333) + (uVar1 & 0xf3333333) * 4;
  uVar2 = (uVar2 >> 2 & 0x33333333) + (uVar2 & 0xf3333333) * 4;
  uVar3 = (uVar3 >> 2 & 0x33333333) + (uVar3 & 0xf3333333) * 4;
  uVar4 = (uVar4 >> 2 & 0x33333333) + (uVar4 & 0xf3333333) * 4;
  uVar1 = uVar1 * 0x10 & 0xf0f0f0f0 | uVar1 >> 4 & 0xf0f0f0f;
  uVar2 = uVar2 * 0x10 & 0xf0f0f0f0 | uVar2 >> 4 & 0xf0f0f0f;
  uVar3 = uVar3 * 0x10 & 0xf0f0f0f0 | uVar3 >> 4 & 0xf0f0f0f;
  uVar4 = uVar4 * 0x10 & 0xf0f0f0f0 | uVar4 >> 4 & 0xf0f0f0f;
  *(uint *)((int)param_1 + 0xc) =
       uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
  *(uint *)((int)param_1 + 8) =
       uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18;
  *(uint *)((int)param_1 + 4) =
       uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18;
  *(uint *)param_1 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18
  ;
  return (char)param_1;
}

