
i128 * __muloti4(i128 *__return_storage_ptr__,i128 *a,i128 *b,c_int *overflow)

{
  uint uVar1;
  uint uVar2;
  ulonglong unaff_1000030f;
  ulonglong unaff_10000317;
  ulonglong unaff_1000031f;
  ulonglong uVar3;
  int in__r7;
  int in__r8;
  int in__r9;
  uint in__r10;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  i128 *piVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  bool bVar21;
  undefined4 *in_stack_00000008;
  
  uVar8 = ZEXT48(a) * (ulonglong)in__r10 >> 0x20;
  uVar12 = (longlong)(int)__return_storage_ptr__ * (longlong)(int)in__r10 + uVar8;
  uVar4 = (ZEXT48(__return_storage_ptr__) * (ulonglong)in__r10 >> 0x20) +
          (ulonglong)CARRY8((longlong)(int)__return_storage_ptr__ * (longlong)(int)in__r10,uVar8);
  uVar13 = (longlong)(int)a * (longlong)in__r9 + uVar12;
  uVar10 = (ZEXT48(a) * (unaff_1000030f & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)a * (longlong)in__r9,uVar12);
  uVar5 = uVar4 + uVar10;
  uVar6 = (longlong)(int)__return_storage_ptr__ * (longlong)in__r9 + uVar5;
  uVar1 = (int)__return_storage_ptr__ >> 0x1f;
  uVar12 = (longlong)(int)in__r10 * (longlong)(int)uVar1;
  uVar3 = uVar6 + uVar12;
  uVar8 = ZEXT48(overflow) * (ulonglong)in__r10 >> 0x20;
  uVar16 = (ZEXT48(b) * (ulonglong)in__r10 >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)b * (longlong)(int)in__r10,uVar8);
  uVar8 = (ZEXT48(overflow) * (unaff_1000030f & 0xffffffff) >> 0x20) +
          (ulonglong)
          CARRY8((longlong)(int)overflow * (longlong)in__r9,
                 (longlong)(int)b * (longlong)(int)in__r10 + uVar8);
  uVar17 = uVar16 + uVar8;
  uVar18 = (longlong)(int)b * (longlong)in__r9 + uVar17;
  uVar16 = (ZEXT48(b) * (unaff_1000030f & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar16,uVar8) +
           (ulonglong)CARRY8((longlong)(int)b * (longlong)in__r9,uVar17);
  uVar17 = (longlong)(int)a * (longlong)(int)in__r10;
  uVar8 = (ulonglong)CARRY8(uVar17,uVar18);
  uVar19 = uVar13 + uVar16 + (ulonglong)CARRY8(uVar17,uVar18);
  uVar8 = (ulonglong)(CARRY8(uVar16,uVar8) || CARRY8(uVar13,uVar16 + uVar8));
  uVar16 = uVar3 + uVar8;
  uVar6 = (ZEXT48(__return_storage_ptr__) * (unaff_1000030f & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8(uVar4,uVar10) +
          (ulonglong)CARRY8((longlong)(int)__return_storage_ptr__ * (longlong)in__r9,uVar5) +
          ((ulonglong)in__r10 * (ulonglong)uVar1 >> 0x20) + uVar12 +
          (longlong)in__r9 * (longlong)(int)uVar1 + (ulonglong)CARRY8(uVar6,uVar12) +
          (ulonglong)CARRY8(uVar3,uVar8);
  uVar11 = (ulonglong)((int)uVar6 >> 0x1f);
  uVar12 = ZEXT48(a) * (unaff_10000317 & 0xffffffff) >> 0x20;
  uVar8 = ZEXT48(overflow) * (unaff_10000317 & 0xffffffff) >> 0x20;
  uVar3 = (longlong)(int)b * (longlong)in__r8 + uVar8;
  uVar5 = (ZEXT48(b) * (unaff_10000317 & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8((longlong)(int)b * (longlong)in__r8,uVar8);
  uVar4 = (longlong)(int)overflow * (longlong)in__r7 + uVar3;
  uVar10 = (ZEXT48(overflow) * (unaff_1000031f & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)overflow * (longlong)in__r7,uVar3);
  uVar13 = uVar5 + uVar10;
  uVar14 = (longlong)(int)b * (longlong)in__r7 + uVar13;
  uVar2 = in__r7 >> 0x1f;
  uVar3 = (longlong)(int)uVar2 * (longlong)(int)overflow;
  uVar15 = uVar14 + uVar3;
  bVar21 = CARRY8((longlong)(int)overflow * (longlong)in__r8,uVar17 + uVar18);
  uVar8 = (ulonglong)bVar21;
  piVar7 = (i128 *)((int)uVar4 + (int)uVar19 + (uint)bVar21);
  uVar8 = (ulonglong)(CARRY8(uVar19,uVar8) || CARRY8(uVar4,uVar19 + uVar8));
  uVar4 = uVar15 + uVar8;
  uVar17 = (ZEXT48(b) * (unaff_1000031f & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar5,uVar10) +
           (ulonglong)CARRY8((longlong)(int)b * (longlong)in__r7,uVar13) +
           ((ulonglong)uVar2 * ZEXT48(overflow) >> 0x20) + (longlong)(int)uVar2 * (longlong)(int)b +
           uVar3 + (ulonglong)CARRY8(uVar14,uVar3) + (ulonglong)CARRY8(uVar15,uVar8);
  uVar14 = (ulonglong)((int)uVar17 >> 0x1f);
  uVar3 = uVar16 + uVar4;
  uVar8 = (ulonglong)CARRY8(uVar16,uVar4);
  bVar21 = CARRY8(uVar17,uVar8) || CARRY8(uVar6,uVar17 + uVar8);
  uVar20 = uVar6 + uVar17 + (ulonglong)CARRY8(uVar16,uVar4);
  uVar8 = (ulonglong)bVar21;
  uVar19 = uVar11 + uVar14 + (ulonglong)bVar21;
  uVar17 = (longlong)in__r8 * (longlong)(int)uVar1;
  uVar15 = (longlong)(int)uVar2 * (longlong)(int)a;
  uVar16 = (longlong)(int)__return_storage_ptr__ * (longlong)in__r8 + uVar12;
  uVar5 = (ZEXT48(__return_storage_ptr__) * (unaff_10000317 & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8((longlong)(int)__return_storage_ptr__ * (longlong)in__r8,uVar12);
  uVar10 = (longlong)(int)a * (longlong)in__r7 + uVar16;
  uVar4 = (ZEXT48(a) * (unaff_1000031f & 0xffffffff) >> 0x20) +
          (ulonglong)CARRY8((longlong)(int)a * (longlong)in__r7,uVar16);
  uVar6 = uVar5 + uVar4;
  uVar13 = (longlong)(int)__return_storage_ptr__ * (longlong)in__r7 + uVar6;
  uVar18 = uVar13 + uVar15 + uVar17;
  uVar16 = (longlong)(int)a * (longlong)in__r8;
  lVar9 = (longlong)((int)piVar7 >> 0x1f);
  uVar12 = (ulonglong)CARRY8(uVar16,uVar3);
  bVar21 = CARRY8(uVar20,uVar12) || CARRY8(uVar10,uVar20 + uVar12);
  uVar12 = (ulonglong)bVar21;
  *in_stack_00000008 = 0;
  if ((((int)__return_storage_ptr__ < 0) &&
      ((in__r10 == 0 && in__r8 == 0) && (in__r9 == 0 && in__r7 == -0x80000000))) ||
     ((uVar16 + uVar3 != lVar9 || uVar18 + uVar19 + (ulonglong)bVar21 != lVar9) ||
      (uVar10 + uVar20 + (ulonglong)CARRY8(uVar16,uVar3) != lVar9 ||
      (ZEXT48(__return_storage_ptr__) * (unaff_1000031f & 0xffffffff) >> 0x20) +
      (ulonglong)CARRY8(uVar5,uVar4) +
      (ulonglong)CARRY8((longlong)(int)__return_storage_ptr__ * (longlong)in__r7,uVar6) +
      ((ulonglong)uVar2 * ZEXT48(a) >> 0x20) +
      (longlong)(int)uVar2 * (longlong)(int)__return_storage_ptr__ + uVar15 +
      ((unaff_10000317 & 0xffffffff) * (ulonglong)uVar1 >> 0x20) + uVar17 +
      (longlong)in__r7 * (longlong)(int)uVar1 + (ulonglong)CARRY8(uVar15,uVar17) +
      (ulonglong)CARRY8(uVar13,uVar15 + uVar17) +
      uVar11 + uVar14 + (ulonglong)(CARRY8(uVar14,uVar8) || CARRY8(uVar11,uVar14 + uVar8)) +
      (ulonglong)(CARRY8(uVar19,uVar12) || CARRY8(uVar18,uVar19 + uVar12)) != lVar9))) {
    *in_stack_00000008 = 1;
  }
  return piVar7;
}

