
i128 * __divmodti4(i128 *__return_storage_ptr__,i128 *a,i128 *b,i128 *rem)

{
  bool bVar1;
  uint uVar2;
  u128 *puVar3;
  i128 *piVar4;
  undefined4 in_register_00000020;
  ulonglong uVar5;
  ulonglong uVar6;
  int iVar7;
  undefined4 in_register_00000028;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  int iVar11;
  undefined4 in_register_00000030;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  int iVar15;
  uint in__r7;
  ulonglong uVar16;
  uint in__r8;
  uint in__r9;
  ulonglong uVar17;
  ulonglong uVar18;
  uint in__r10;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  int *in_stack_00000008;
  
  uVar12 = CONCAT44(in_register_00000030,rem);
  uVar8 = CONCAT44(in_register_00000028,b);
                    /* Unresolved local var: i128 d@[???] */
  uVar5 = CONCAT44(in_register_00000020,a);
                    /* Unresolved local var: i128 s_a@[???]
                       Unresolved local var: i128 s_b@[???]
                       Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 s@[???] */
  uVar2 = (int)__return_storage_ptr__ >> 0x1f;
  uVar22 = (ulonglong)(int)uVar2;
  uVar13 = uVar22 ^ uVar12;
  uVar9 = uVar22 ^ uVar8;
  uVar14 = uVar13 - uVar22;
  uVar6 = uVar22 ^ uVar5;
  bVar1 = uVar9 - uVar22 < (ulonglong)(uVar13 < uVar22);
  uVar10 = uVar9 - (uVar22 + (uVar13 < uVar22));
  uVar13 = uVar6 - (uVar22 + (uVar9 < uVar22 || bVar1));
  puVar3 = udivmod__func_180((u128 *)((uVar2 ^ (uint)__return_storage_ptr__) -
                                     (uVar2 + (uVar6 < uVar22 ||
                                              uVar6 - uVar22 < (ulonglong)(uVar9 < uVar22 || bVar1))
                                     )),(u128 *)uVar13,(u128 *)uVar10,(__u128)uVar14);
  uVar2 = (int)(in__r7 ^ (uint)__return_storage_ptr__) >> 0x1f;
  uVar16 = (ulonglong)(int)uVar2;
  uVar14 = uVar14 ^ uVar16;
  uVar22 = uVar14 - uVar16;
  uVar10 = uVar10 ^ uVar16;
  bVar1 = uVar10 - uVar16 < (ulonglong)(uVar14 < uVar16);
  uVar14 = uVar10 - (uVar16 + (uVar14 < uVar16));
  uVar13 = uVar13 ^ uVar16;
  uVar9 = uVar13 - (uVar16 + (uVar10 < uVar16 || bVar1));
  uVar6 = (uVar22 & 0xffffffff) * (ulonglong)in__r10 >> 0x20;
  piVar4 = (i128 *)(((uint)puVar3 ^ uVar2) -
                   (uVar2 + (uVar13 < uVar16 ||
                            uVar13 - uVar16 < (ulonglong)(uVar10 < uVar16 || bVar1))));
  iVar11 = (int)uVar14;
  uVar13 = (longlong)iVar11 * (longlong)(int)in__r10 + uVar6;
  uVar19 = ((uVar14 & 0xffffffff) * (ulonglong)in__r10 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar11 * (longlong)(int)in__r10,uVar6);
  iVar15 = (int)uVar22;
  uVar10 = (longlong)iVar15 * (longlong)(int)in__r9 + uVar13;
  uVar13 = ((uVar22 & 0xffffffff) * (ulonglong)in__r9 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar15 * (longlong)(int)in__r9,uVar13);
  uVar16 = uVar19 + uVar13;
  uVar17 = (longlong)iVar11 * (longlong)(int)in__r9 + uVar16;
  iVar7 = (int)uVar9;
  uVar6 = (longlong)(int)in__r10 * (longlong)iVar7;
  uVar20 = (longlong)(int)in__r8 * (longlong)iVar15 + uVar6;
  uVar18 = uVar17 + uVar20;
  uVar21 = (longlong)iVar15 * (longlong)(int)in__r10;
  bVar1 = uVar8 - uVar10 < (ulonglong)(uVar12 < uVar21);
  in_stack_00000008[2] = (int)b - ((int)uVar10 + (uint)(uVar12 < uVar21));
  in_stack_00000008[3] = (int)rem - (int)uVar21;
  in_stack_00000008[1] = (int)a - ((int)uVar18 + (uint)(uVar8 < uVar10 || bVar1));
  *in_stack_00000008 =
       (int)__return_storage_ptr__ -
       ((int)((uVar14 & 0xffffffff) * (ulonglong)in__r9 >> 0x20) + (uint)CARRY8(uVar19,uVar13) +
        (uint)CARRY8((longlong)iVar11 * (longlong)(int)in__r9,uVar16) +
        (int)((ulonglong)in__r8 * (uVar22 & 0xffffffff) >> 0x20) + in__r8 * iVar11 + in__r7 * iVar15
        + (int)((ulonglong)in__r10 * (uVar9 & 0xffffffff) >> 0x20) + in__r10 * (int)piVar4 +
          in__r9 * iVar7 + (uint)CARRY8((longlong)(int)in__r8 * (longlong)iVar15,uVar6) +
        (uint)CARRY8(uVar17,uVar20) +
       (uint)(uVar5 < uVar18 || uVar5 - uVar18 < (ulonglong)(uVar8 < uVar10 || bVar1)));
  return piVar4;
}

