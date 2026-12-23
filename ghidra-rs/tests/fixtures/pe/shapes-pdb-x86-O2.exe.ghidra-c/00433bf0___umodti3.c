
undefined1 __cdecl __umodti3(ulong128 *param_1,ulong128 param_2,ulong128 param_3)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  undefined4 in_stack_ffffffd0;
  undefined4 in_stack_ffffffd4;
  ulong128 *in_stack_ffffffd8;
  undefined4 local_24;
  
  auVar1._8_4_ = (undefined4)param_3;
  auVar1._0_8_ = SUB168((undefined1  [16])param_2 >> 0x40,0);
  auVar1._12_4_ = param_3._4_4_;
  auVar2._4_4_ = (int)register0x00000010 + -0x30;
  auVar2._0_4_ = param_3._8_4_;
  auVar2._8_4_ = in_stack_ffffffd0;
  auVar2._12_4_ = in_stack_ffffffd4;
  udivmod__func_183((ulong128 *)param_2,(ulong128)auVar1,(ulong128)auVar2,in_stack_ffffffd8);
  *(undefined4 *)param_1 = in_stack_ffffffd0;
  *(ulong128 **)((int)param_1 + 8) = in_stack_ffffffd8;
  *(undefined4 *)((int)param_1 + 0xc) = local_24;
  *(undefined4 *)((int)param_1 + 4) = in_stack_ffffffd4;
  return (char)param_1;
}

