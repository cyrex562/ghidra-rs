
i128 * __divti3(i128 *__return_storage_ptr__,i128 *a,i128 *b)

{
  bool bVar1;
  uint uVar2;
  u128 *puVar3;
  undefined4 in_register_00000020;
  ulonglong uVar4;
  undefined4 in_register_00000028;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong in_r6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint in__r7;
  ulonglong uVar9;
  
                    /* Unresolved local var: i128 s_a@[???]
                       Unresolved local var: i128 s_b@[???]
                       Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 s@[???] */
  uVar2 = (int)__return_storage_ptr__ >> 0x1f;
  uVar9 = (ulonglong)(int)uVar2;
  uVar7 = uVar9 ^ in_r6;
  uVar5 = uVar9 ^ CONCAT44(in_register_00000028,b);
  uVar8 = uVar7 - uVar9;
  uVar4 = uVar9 ^ CONCAT44(in_register_00000020,a);
  bVar1 = uVar5 - uVar9 < (ulonglong)(uVar7 < uVar9);
  uVar6 = uVar5 - (uVar9 + (uVar7 < uVar9));
  uVar7 = uVar4 - (uVar9 + (uVar5 < uVar9 || bVar1));
  puVar3 = udivmod__func_180((u128 *)((uVar2 ^ (uint)__return_storage_ptr__) -
                                     (uVar2 + (uVar4 < uVar9 ||
                                              uVar4 - uVar9 < (ulonglong)(uVar5 < uVar9 || bVar1))))
                             ,(u128 *)uVar7,(u128 *)uVar6,(__u128)uVar8);
  uVar2 = (int)(in__r7 ^ (uint)__return_storage_ptr__) >> 0x1f;
  uVar4 = (ulonglong)(int)uVar2;
  return (i128 *)(((uint)puVar3 ^ uVar2) -
                 (uVar2 + ((uVar7 ^ uVar4) < uVar4 ||
                          (uVar7 ^ uVar4) - uVar4 <
                          (ulonglong)
                          ((uVar6 ^ uVar4) < uVar4 ||
                          (uVar6 ^ uVar4) - uVar4 < (ulonglong)((uVar8 ^ uVar4) < uVar4)))));
}

