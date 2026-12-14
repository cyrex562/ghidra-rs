
i128 * __divmodti4(i128 *__return_storage_ptr__,i128 a,i128 *rem)

{
  uint uVar1;
  uint uVar2;
  i128 *piVar3;
  longlong lVar4;
  undefined1 a_ [16];
  longlong lVar5;
  longlong lVar6;
  undefined1 b_ [16];
  uint uVar7;
  uint uVar8;
  u128 *puVar9;
  i128 *piVar10;
  uint extraout_v1;
  u128 *__return_storage_ptr___00;
  uint uVar11;
  uint in_a1;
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
  undefined4 unaff_s2;
  undefined4 unaff_s3;
  undefined4 unaff_s4;
  undefined4 unaff_s5;
  undefined4 unaff_s6;
  undefined4 unaff_s7;
  __u128 unaff_s8;
  uint uVar22;
  uint uVar23;
  uint in_stack_0000001c;
  int *in_stack_00000020;
  
                    /* Unresolved local var: i128 d@[???] */
  uVar22 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar23 = SUB164((undefined1  [16])a >> 0x60,0);
                    /* Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 s@[???] */
  uVar8 = (uint)(in_a1 != 0);
  if (in_a1 == 0) {
    uVar8 = (uint)(__return_storage_ptr__ != (i128 *)0x0);
  }
  uVar7 = (uint)a;
  if ((int)a._4_4_ < 0) {
    uVar7 = -(uint)a - uVar8;
  }
  uVar12 = in_a1;
  __return_storage_ptr___00 = (u128 *)__return_storage_ptr__;
  uVar14 = a._4_4_;
  if ((int)a._4_4_ < 0) {
    uVar12 = -(in_a1 + (__return_storage_ptr__ != (i128 *)0x0));
    __return_storage_ptr___00 = (u128 *)-(int)__return_storage_ptr__;
    uVar14 = -(a._4_4_ + ((uint)a != 0) + (uint)(-(uint)a < uVar8));
  }
  a_._12_4_ = unaff_s3;
  a_._8_4_ = unaff_s2;
  a_._4_4_ = uVar14;
  a_._0_4_ = uVar7;
  b_._4_4_ = unaff_s5;
  b_._0_4_ = unaff_s4;
  b_._8_4_ = unaff_s6;
  b_._12_4_ = unaff_s7;
  puVar9 = udivmod__func_180(__return_storage_ptr___00,(u128)a_,(u128)b_,unaff_s8);
  uVar7 = (int)(in_stack_0000001c ^ a._4_4_) >> 0x1f;
  uVar14 = (uint)(((uint)puVar9 ^ uVar7) < uVar7);
  uVar16 = ((uint)__return_storage_ptr___00 ^ uVar7) - uVar7;
  piVar10 = (i128 *)(((uint)puVar9 ^ uVar7) - uVar7);
  uVar8 = (uint)((extraout_v1 ^ uVar7) < uVar7);
  if (extraout_v1 == 0) {
    uVar8 = uVar14;
  }
  uVar11 = uVar16 - uVar8;
  uVar14 = ((extraout_v1 ^ uVar7) - uVar7) - uVar14;
  lVar4 = (ulonglong)uVar22 * (ulonglong)uVar11;
  uVar1 = (uint)(ZEXT48(rem) * ZEXT48(piVar10));
  uVar2 = (uint)((ulonglong)uVar14 * (ulonglong)uVar23);
  piVar3 = (i128 *)(ZEXT48(piVar10) * (ulonglong)uVar22);
  uVar18 = uVar1 + (int)lVar4;
  lVar5 = (ulonglong)uVar14 * (ulonglong)uVar22 + (ZEXT48(piVar10) * (ulonglong)uVar22 >> 0x20);
  lVar6 = ZEXT48(piVar10) * (ulonglong)uVar23 + lVar5;
  uVar13 = (uint)lVar6;
  uVar21 = (uint)(__return_storage_ptr__ < piVar3);
  uVar17 = (uint)((ulonglong)lVar6 >> 0x20);
  *in_stack_00000020 = (int)__return_storage_ptr__ - (int)piVar3;
  uVar20 = uVar2 + uVar17;
  uVar19 = uVar20 + uVar18;
  uVar15 = (uint)(in_a1 < uVar13);
  if (in_a1 == uVar13) {
    uVar15 = uVar21;
  }
  in_stack_00000020[1] = (in_a1 - uVar13) - uVar21;
  in_stack_00000020[2] = ((uint)a - uVar19) - uVar15;
  in_stack_00000020[3] =
       ((a._4_4_ -
        ((int)((ulonglong)uVar14 * (ulonglong)uVar23 >> 0x20) +
         (uint)(uVar17 < (uint)((ulonglong)lVar5 >> 0x20)) + (uint)(uVar20 < uVar2) +
         (int)(ZEXT48(rem) * ZEXT48(piVar10) >> 0x20) + (int)rem * uVar14 +
         in_stack_0000001c * (int)piVar10 +
         (int)((ulonglong)lVar4 >> 0x20) +
         uVar22 * ((((uVar12 ^ uVar7) - uVar7) -
                   (uint)(((uint)__return_storage_ptr___00 ^ uVar7) < uVar7)) -
                  (uint)(uVar16 < uVar8)) + uVar23 * uVar11 + (uint)(uVar18 < uVar1) +
        (uint)(uVar19 < uVar20))) - (uint)((uint)a < uVar19)) - (uint)((uint)a - uVar19 < uVar15);
  return piVar10;
}

