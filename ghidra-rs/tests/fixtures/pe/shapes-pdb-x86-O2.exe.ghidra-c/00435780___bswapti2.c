
undefined1 __cdecl __bswapti2(ulong128 *param_1,ulong128 param_2)

{
  uint in_stack_00000008;
  
  *(uint *)((int)param_1 + 0xc) =
       in_stack_00000008 << 0x18 | in_stack_00000008 >> 0x18 | in_stack_00000008 >> 8 & 0xff00 |
       (in_stack_00000008 & 0xff00) << 8;
  *(uint *)((int)param_1 + 8) =
       (uint)param_2 << 0x18 |
       ((uint)param_2 & 0xff00) << 8 | (uint)param_2 >> 0x18 | (uint)param_2 >> 8 & 0xff00;
  *(uint *)((int)param_1 + 4) =
       param_2._4_4_ >> 0x18 | (param_2._4_4_ & 0xff0000) >> 8 | (param_2._4_4_ & 0xff00) << 8 |
       param_2._4_4_ << 0x18;
  *(uint *)param_1 =
       param_2._8_4_ >> 0x18 | (param_2._8_4_ & 0xff0000) >> 8 | (param_2._8_4_ & 0xff00) << 8 |
       param_2._8_4_ << 0x18;
  return (char)param_1;
}

