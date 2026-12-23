
undefined1 __cdecl __modti3(ulong128 *param_1,ulong128 param_2,ulong128 param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  uint uVar9;
  uint uVar10;
  uint in_stack_00000008;
  undefined8 in_stack_ffffffa0;
  ulong128 *in_stack_ffffffa8;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  
  uVar10 = (int)param_2._8_4_ >> 0x1f;
  uVar9 = (int)param_3._8_4_ >> 0x1f;
  uVar1 = (uint)((in_stack_00000008 ^ uVar10) < uVar10);
  uVar4 = ((uint)param_2 ^ uVar10) - uVar10;
  uVar2 = (uint)((param_2._12_4_ ^ uVar9) < uVar9);
  uVar5 = ((uint)param_3 ^ uVar9) - uVar9;
  uVar3 = (uint)(((uint)param_3 ^ uVar9) < uVar9 || uVar5 < uVar2);
  uVar6 = (param_3._4_4_ ^ uVar9) - uVar9;
  auVar7._4_4_ = (param_2._12_4_ ^ uVar9) - uVar9;
  auVar7._0_4_ = ((param_2._8_4_ ^ uVar10) - uVar10) -
                 (uint)((param_2._4_4_ ^ uVar10) < uVar10 ||
                       (param_2._4_4_ ^ uVar10) - uVar10 <
                       (uint)(((uint)param_2 ^ uVar10) < uVar10 || uVar4 < uVar1));
  auVar7._8_4_ = uVar5 - uVar2;
  auVar7._12_4_ = uVar6 - uVar3;
  auVar8._4_4_ = &local_40;
  auVar8._0_4_ = ((param_3._8_4_ ^ uVar9) - uVar9) -
                 (uint)((param_3._4_4_ ^ uVar9) < uVar9 || uVar6 < uVar3);
  auVar8._8_8_ = in_stack_ffffffa0;
  udivmod__func_183((ulong128 *)(uVar4 - uVar1),(ulong128)auVar7,(ulong128)auVar8,in_stack_ffffffa8)
  ;
  uVar1 = (uint)((local_40 ^ uVar10) < uVar10);
  uVar3 = (local_3c ^ uVar10) - uVar10;
  *(uint *)param_1 = (local_40 ^ uVar10) - uVar10;
  uVar2 = (uint)((local_3c ^ uVar10) < uVar10 || uVar3 < uVar1);
  uVar4 = (local_38 ^ uVar10) - uVar10;
  *(uint *)((int)param_1 + 4) = uVar3 - uVar1;
  *(uint *)((int)param_1 + 8) = uVar4 - uVar2;
  *(uint *)((int)param_1 + 0xc) =
       ((local_34 ^ uVar10) - uVar10) - (uint)((local_38 ^ uVar10) < uVar10 || uVar4 < uVar2);
  return (char)param_1;
}

