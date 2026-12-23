
undefined1 __cdecl __muloti4(ulong128 *param_1,ulong128 param_2,ulong128 param_3,int *param_4)

{
  int iVar1;
  longlong lVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint in_stack_00000008;
  
  uVar3 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)param_2._12_4_);
  lVar2 = (ulonglong)param_2._8_4_ * (ulonglong)param_2._12_4_ +
          ((ulonglong)param_2._4_4_ * (ulonglong)param_2._12_4_ >> 0x20);
  uVar21 = (uint)lVar2;
  uVar25 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar16 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)(uint)param_3 >> 0x20);
  uVar4 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)(uint)param_3);
  uVar5 = uVar4 + uVar21;
  uVar21 = (uint)CARRY4(uVar4,uVar21);
  uVar11 = uVar16 + uVar25;
  uVar27 = uVar11 + uVar21;
  uVar6 = (uint)((ulonglong)param_2._8_4_ * (ulonglong)(uint)param_3);
  uVar7 = uVar6 + uVar27;
  uVar22 = (int)param_2._8_4_ >> 0x1f;
  uVar8 = (uint)((ulonglong)param_2._12_4_ * (ulonglong)uVar22);
  uVar28 = uVar7 + uVar8;
  lVar2 = (ulonglong)(uint)param_2 * (ulonglong)param_2._12_4_ +
          ((ulonglong)in_stack_00000008 * (ulonglong)param_2._12_4_ >> 0x20);
  uVar13 = (uint)lVar2;
  uVar26 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar17 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)(uint)param_3 >> 0x20);
  uVar9 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)(uint)param_3);
  uVar4 = (uint)CARRY4(uVar9,uVar13);
  uVar29 = uVar17 + uVar26;
  lVar2 = (ulonglong)(uint)param_2 * (ulonglong)(uint)param_3 +
          (ulonglong)CONCAT14(CARRY4(uVar17,uVar26) || CARRY4(uVar29,uVar4),uVar29 + uVar4);
  uVar4 = (uint)lVar2;
  uVar26 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar17 = uVar4 + uVar3;
  uVar4 = (uint)CARRY4(uVar4,uVar3);
  uVar29 = uVar26 + uVar5;
  uVar18 = uVar29 + uVar4;
  uVar29 = (uint)(CARRY4(uVar26,uVar5) || CARRY4(uVar29,uVar4));
  uVar4 = uVar28 + uVar29;
  uVar26 = (int)((ulonglong)param_2._12_4_ * (ulonglong)uVar22 >> 0x20) + uVar8 +
           (uint)param_3 * uVar22 +
           (int)((ulonglong)param_2._8_4_ * (ulonglong)(uint)param_3 >> 0x20) +
           (uint)(CARRY4(uVar16,uVar25) || CARRY4(uVar11,uVar21)) + (uint)CARRY4(uVar6,uVar27) +
           (uint)CARRY4(uVar7,uVar8) + (uint)CARRY4(uVar28,uVar29);
  uVar23 = (int)uVar26 >> 0x1f;
  uVar7 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)param_3._4_4_);
  lVar2 = (ulonglong)(uint)param_2 * (ulonglong)param_3._4_4_ +
          ((ulonglong)in_stack_00000008 * (ulonglong)param_3._4_4_ >> 0x20);
  uVar29 = (uint)lVar2;
  uVar6 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar16 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)param_3._8_4_ >> 0x20);
  uVar21 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)param_3._8_4_);
  uVar5 = uVar21 + uVar29;
  uVar21 = (uint)CARRY4(uVar21,uVar29);
  uVar11 = uVar16 + uVar6;
  uVar8 = (int)param_3._8_4_ >> 0x1f;
  iVar10 = (int)((ulonglong)uVar8 * (ulonglong)in_stack_00000008);
  uVar29 = (uint)CARRY4(uVar7,uVar17);
  uVar3 = uVar5 + uVar18;
  iVar1 = uVar3 + uVar29;
  lVar2 = (ulonglong)(uint)param_2 * (ulonglong)param_3._8_4_ +
          (ulonglong)CONCAT14(CARRY4(uVar16,uVar6) || CARRY4(uVar11,uVar21),uVar11 + uVar21) +
          CONCAT44((int)((ulonglong)uVar8 * (ulonglong)in_stack_00000008 >> 0x20) +
                   (uint)param_2 * uVar8 + iVar10,iVar10) +
          (ulonglong)(CARRY4(uVar5,uVar18) || CARRY4(uVar3,uVar29));
  uVar21 = (uint)lVar2;
  uVar29 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar16 = (int)uVar29 >> 0x1f;
  uVar24 = uVar21 + uVar4;
  uVar4 = (uint)CARRY4(uVar21,uVar4);
  uVar6 = uVar29 + uVar26 + uVar4;
  uVar4 = (uint)(CARRY4(uVar29,uVar26) || CARRY4(uVar29 + uVar26,uVar4));
  uVar14 = uVar23 + uVar16 + uVar4;
  uVar26 = (uint)((ulonglong)param_3._4_4_ * (ulonglong)uVar22);
  uVar18 = (uint)((ulonglong)uVar8 * (ulonglong)param_2._4_4_);
  uVar25 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)param_3._4_4_);
  lVar2 = (ulonglong)param_2._8_4_ * (ulonglong)param_3._4_4_ +
          ((ulonglong)param_2._4_4_ * (ulonglong)param_3._4_4_ >> 0x20);
  uVar29 = (uint)lVar2;
  uVar19 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar20 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)param_3._8_4_ >> 0x20);
  uVar21 = (uint)((ulonglong)param_2._4_4_ * (ulonglong)param_3._8_4_);
  uVar11 = uVar21 + uVar29;
  uVar21 = (uint)CARRY4(uVar21,uVar29);
  uVar3 = uVar20 + uVar19;
  uVar15 = uVar3 + uVar21;
  uVar27 = (uint)((ulonglong)param_2._8_4_ * (ulonglong)param_3._8_4_);
  uVar28 = uVar27 + uVar15;
  uVar12 = uVar28 + uVar18 + uVar26;
  uVar29 = (uint)CARRY4(uVar25,uVar24);
  uVar5 = uVar11 + uVar6;
  uVar11 = (uint)(CARRY4(uVar11,uVar6) || CARRY4(uVar5,uVar29));
  uVar6 = uVar12 + uVar14;
  iVar10 = iVar1 >> 0x1f;
  *param_3._12_4_ = 0;
  if ((((int)param_2._8_4_ < 0) &&
      (((uint)param_3 == 0 && param_3._8_4_ == 0x80000000) &&
       (param_2._12_4_ == 0 && param_3._4_4_ == 0))) ||
     ((iVar10 != uVar5 + uVar29 ||
      (int)((ulonglong)param_2._8_4_ * (ulonglong)param_3._8_4_ >> 0x20) +
      (uint)(CARRY4(uVar20,uVar19) || CARRY4(uVar3,uVar21)) + (uint)CARRY4(uVar27,uVar15) +
      (int)((ulonglong)uVar8 * (ulonglong)param_2._4_4_ >> 0x20) + uVar8 * param_2._8_4_ + uVar18 +
      (int)((ulonglong)param_3._4_4_ * (ulonglong)uVar22 >> 0x20) + uVar26 + param_3._8_4_ * uVar22
      + (uint)CARRY4(uVar18,uVar26) + (uint)CARRY4(uVar28,uVar18 + uVar26) +
      uVar16 + uVar23 + (uint)(CARRY4(uVar23,uVar16) || CARRY4(uVar23 + uVar16,uVar4)) +
      (uint)(CARRY4(uVar12,uVar14) || CARRY4(uVar6,uVar11)) != iVar10) ||
      (uVar25 + uVar24 != iVar10 || uVar6 + uVar11 != iVar10))) {
    *param_3._12_4_ = 1;
  }
  *(uint *)((int)param_1 + 4) = uVar9 + uVar13;
  *(int *)param_1 = (int)((ulonglong)in_stack_00000008 * (ulonglong)param_2._12_4_);
  *(uint *)((int)param_1 + 8) = uVar7 + uVar17;
  *(int *)((int)param_1 + 0xc) = iVar1;
  return (char)param_1;
}

