
undefined1 __cdecl
__divmodti4(ulong128 *param_1,ulong128 param_2,ulong128 param_3,ulong128 *param_4)

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  longlong lVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  ulong128 *puVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint in_stack_00000008;
  undefined4 in_stack_ffffffb0;
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
  uVar24 = (int)param_3._8_4_ >> 0x1f;
  uVar19 = (int)param_2._8_4_ >> 0x1f;
  uVar8 = (uint)((in_stack_00000008 ^ uVar19) < uVar19);
  uVar9 = ((uint)param_2 ^ uVar19) - uVar19;
  uVar23 = (uint)((param_2._12_4_ ^ uVar24) < uVar24);
  uVar1 = ((uint)param_3 ^ uVar24) - uVar24;
  uVar13 = (uint)(((uint)param_3 ^ uVar24) < uVar24 || uVar1 < uVar23);
  uVar2 = (param_3._4_4_ ^ uVar24) - uVar24;
  puVar16 = (ulong128 *)(uVar2 - uVar13);
  uVar13 = ((param_3._8_4_ ^ uVar24) - uVar24) -
           (uint)((param_3._4_4_ ^ uVar24) < uVar24 || uVar2 < uVar13);
  auVar3._4_4_ = (param_2._12_4_ ^ uVar24) - uVar24;
  auVar3._0_4_ = ((param_2._8_4_ ^ uVar19) - uVar19) -
                 (uint)((param_2._4_4_ ^ uVar19) < uVar19 ||
                       (param_2._4_4_ ^ uVar19) - uVar19 <
                       (uint)(((uint)param_2 ^ uVar19) < uVar19 || uVar9 < uVar8));
  auVar3._8_4_ = uVar1 - uVar23;
  auVar3._12_4_ = puVar16;
  auVar4._4_4_ = 0;
  auVar4._0_4_ = uVar13;
  auVar4._8_4_ = in_stack_ffffffb0;
  auVar4._12_4_ = uVar13;
  udivmod__func_183((ulong128 *)(uVar9 - uVar8),(ulong128)auVar3,(ulong128)auVar4,puVar16);
  uVar13 = (int)(param_3._8_4_ ^ param_2._8_4_) >> 0x1f;
  uVar20 = (local_30 ^ uVar13) - uVar13;
  uVar8 = (uint)((local_30 ^ uVar13) < uVar13);
  uVar23 = (local_2c ^ uVar13) - uVar13;
  uVar14 = uVar23 - uVar8;
  uVar8 = (uint)((local_2c ^ uVar13) < uVar13 || uVar23 < uVar8);
  uVar23 = (local_28 ^ uVar13) - uVar13;
  uVar17 = uVar23 - uVar8;
  iVar6 = ((local_24 ^ uVar13) - uVar13) - (uint)((local_28 ^ uVar13) < uVar13 || uVar23 < uVar8);
  uVar19 = (uint)((ulonglong)param_3._4_4_ * (ulonglong)uVar20);
  uVar24 = (uint)((ulonglong)param_2._12_4_ * (ulonglong)uVar17);
  uVar22 = uVar24 + uVar19;
  uVar7 = (uint)((ulonglong)uVar20 * (ulonglong)param_2._12_4_);
  lVar5 = (ulonglong)uVar14 * (ulonglong)param_2._12_4_ +
          ((ulonglong)uVar20 * (ulonglong)param_2._12_4_ >> 0x20);
  uVar23 = (uint)lVar5;
  uVar21 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar18 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)param_3 >> 0x20);
  uVar8 = (uint)((ulonglong)uVar20 * (ulonglong)(uint)param_3);
  uVar9 = uVar8 + uVar23;
  uVar8 = (uint)CARRY4(uVar8,uVar23);
  uVar23 = uVar18 + uVar21;
  uVar15 = uVar23 + uVar8;
  uVar10 = (uint)((ulonglong)uVar14 * (ulonglong)(uint)param_3);
  uVar11 = uVar10 + uVar15;
  uVar12 = uVar11 + uVar22;
  uVar13 = (uint)(in_stack_00000008 < uVar7);
  uVar1 = (uint)param_2 - uVar9;
  uVar9 = (uint)((uint)param_2 < uVar9 || uVar1 < uVar13);
  uVar2 = param_2._4_4_ - uVar12;
  param_3._12_4_[1] = uVar1 - uVar13;
  param_3._12_4_[3] =
       (param_2._8_4_ -
       ((int)((ulonglong)uVar14 * (ulonglong)(uint)param_3 >> 0x20) +
        (uint)(CARRY4(uVar18,uVar21) || CARRY4(uVar23,uVar8)) + (uint)CARRY4(uVar10,uVar15) +
        (uint)param_3 * uVar17 + (int)((ulonglong)param_2._12_4_ * (ulonglong)uVar17 >> 0x20) +
        param_2._12_4_ * iVar6 +
        param_3._8_4_ * uVar20 + (int)((ulonglong)param_3._4_4_ * (ulonglong)uVar20 >> 0x20) +
        param_3._4_4_ * uVar14 + (uint)CARRY4(uVar24,uVar19) + (uint)CARRY4(uVar11,uVar22))) -
       (uint)(param_2._4_4_ < uVar12 || uVar2 < uVar9);
  *param_3._12_4_ = in_stack_00000008 - uVar7;
  param_3._12_4_[2] = uVar2 - uVar9;
  *(uint *)((int)param_1 + 8) = uVar17;
  *(uint *)param_1 = uVar20;
  *(uint *)((int)param_1 + 4) = uVar14;
  *(int *)((int)param_1 + 0xc) = iVar6;
  return (char)param_1;
}

