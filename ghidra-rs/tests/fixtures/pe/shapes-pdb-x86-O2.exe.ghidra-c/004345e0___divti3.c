
undefined1 __cdecl __divti3(ulong128 *param_1,ulong128 param_2,ulong128 param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint in_stack_00000008;
  undefined8 in_stack_ffffffb0;
  ulong128 *in_stack_ffffffb8;
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
  uVar9 = (int)param_3._8_4_ >> 0x1f;
  uVar8 = (int)param_2._8_4_ >> 0x1f;
  uVar1 = (uint)((in_stack_00000008 ^ uVar8) < uVar8);
  uVar4 = ((uint)param_2 ^ uVar8) - uVar8;
  uVar2 = (uint)((param_2._12_4_ ^ uVar9) < uVar9);
  uVar10 = ((uint)param_3 ^ uVar9) - uVar9;
  uVar3 = (uint)(((uint)param_3 ^ uVar9) < uVar9 || uVar10 < uVar2);
  uVar5 = (param_3._4_4_ ^ uVar9) - uVar9;
  auVar6._4_4_ = (param_2._12_4_ ^ uVar9) - uVar9;
  auVar6._0_4_ = ((param_2._8_4_ ^ uVar8) - uVar8) -
                 (uint)((param_2._4_4_ ^ uVar8) < uVar8 ||
                       (param_2._4_4_ ^ uVar8) - uVar8 <
                       (uint)(((uint)param_2 ^ uVar8) < uVar8 || uVar4 < uVar1));
  auVar6._8_4_ = uVar10 - uVar2;
  auVar6._12_4_ = uVar5 - uVar3;
  auVar7._4_4_ = 0;
  auVar7._0_4_ = ((param_3._8_4_ ^ uVar9) - uVar9) -
                 (uint)((param_3._4_4_ ^ uVar9) < uVar9 || uVar5 < uVar3);
  auVar7._8_8_ = in_stack_ffffffb0;
  udivmod__func_183((ulong128 *)(uVar4 - uVar1),(ulong128)auVar6,(ulong128)auVar7,in_stack_ffffffb8)
  ;
  uVar10 = (int)(param_3._8_4_ ^ param_2._8_4_) >> 0x1f;
  uVar1 = (uint)((local_30 ^ uVar10) < uVar10);
  uVar3 = (local_2c ^ uVar10) - uVar10;
  *(uint *)param_1 = (local_30 ^ uVar10) - uVar10;
  uVar2 = (uint)((local_2c ^ uVar10) < uVar10 || uVar3 < uVar1);
  uVar4 = (local_28 ^ uVar10) - uVar10;
  *(uint *)((int)param_1 + 4) = uVar3 - uVar1;
  *(uint *)((int)param_1 + 8) = uVar4 - uVar2;
  *(uint *)((int)param_1 + 0xc) =
       ((local_24 ^ uVar10) - uVar10) - (uint)((local_28 ^ uVar10) < uVar10 || uVar4 < uVar2);
  return (char)param_1;
}

