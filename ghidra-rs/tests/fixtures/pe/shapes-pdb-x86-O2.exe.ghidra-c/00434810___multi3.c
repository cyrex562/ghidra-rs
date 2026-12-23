
undefined1 __cdecl __multi3(ulong128 *param_1,ulong128 param_2,ulong128 param_3)

{
  uint uVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint in_stack_00000008;
  undefined4 local_34;
  uint local_30;
  
  uVar9 = (uint)((ulonglong)param_2._12_4_ * (ulonglong)(uint)param_2 >> 0x20);
  uVar3 = (uint)((ulonglong)param_2._12_4_ * (ulonglong)(uint)param_2);
  uVar10 = (uint)((ulonglong)(uint)param_3 * (ulonglong)in_stack_00000008 >> 0x20);
  uVar4 = (uint)((ulonglong)(uint)param_3 * (ulonglong)in_stack_00000008);
  uVar5 = (uint)((ulonglong)param_2._12_4_ * (ulonglong)param_2._4_4_);
  uVar6 = (uint)((ulonglong)param_3._4_4_ * (ulonglong)in_stack_00000008);
  local_34 = (undefined4)((ulonglong)param_2._12_4_ * (ulonglong)in_stack_00000008);
  lVar2 = (ulonglong)(uint)param_3 * (ulonglong)(uint)param_2 +
          CONCAT44(in_stack_00000008 * param_3._8_4_ +
                   (int)((ulonglong)param_3._4_4_ * (ulonglong)in_stack_00000008 >> 0x20) +
                   (uint)param_2 * param_3._4_4_ +
                   (int)((ulonglong)param_2._12_4_ * (ulonglong)param_2._4_4_ >> 0x20) +
                   (uint)param_3 * param_2._4_4_ + param_2._12_4_ * param_2._8_4_ +
                   (uint)CARRY4(uVar6,uVar5),uVar6 + uVar5);
  uVar7 = (uint)lVar2;
  local_30 = (uint)((ulonglong)param_2._12_4_ * (ulonglong)in_stack_00000008 >> 0x20);
  uVar11 = uVar3 + local_30;
  uVar3 = (uint)CARRY4(uVar3,local_30);
  uVar6 = uVar7 + uVar9;
  uVar8 = uVar6 + uVar3;
  uVar5 = (uint)CARRY4(uVar11,uVar4);
  uVar1 = uVar8 + uVar10;
  *(uint *)((int)param_1 + 8) = uVar1 + uVar5;
  *(undefined4 *)param_1 = local_34;
  *(uint *)((int)param_1 + 4) = uVar11 + uVar4;
  *(uint *)((int)param_1 + 0xc) =
       (int)((ulonglong)lVar2 >> 0x20) + (uint)(CARRY4(uVar7,uVar9) || CARRY4(uVar6,uVar3)) +
       (uint)(CARRY4(uVar8,uVar10) || CARRY4(uVar1,uVar5));
  return (char)param_1;
}

