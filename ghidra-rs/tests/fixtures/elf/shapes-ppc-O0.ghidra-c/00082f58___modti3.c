
i128 * __modti3(i128 *__return_storage_ptr__,i128 *a,i128 *b)

{
  bool bVar1;
  uint uVar2;
  undefined4 in_register_00000020;
  ulonglong uVar3;
  undefined4 in_register_00000028;
  ulonglong uVar4;
  ulonglong in_r6;
  ulonglong uVar5;
  ulonglong uVar6;
  uint local_18;
  uint local_14;
  uint local_10;
  uint local_c;
  
                    /* Unresolved local var: i128 s_a@[???]
                       Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: u128 r@[???] */
  uVar2 = (int)__return_storage_ptr__ >> 0x1f;
  uVar6 = (ulonglong)(int)uVar2;
  uVar5 = in_r6 ^ uVar6;
  uVar4 = CONCAT44(in_register_00000028,b) ^ uVar6;
  uVar3 = CONCAT44(in_register_00000020,a) ^ uVar6;
  bVar1 = uVar4 - uVar6 < (ulonglong)(uVar5 < uVar6);
  udivmod__func_180((u128 *)(((uint)__return_storage_ptr__ ^ uVar2) -
                            (uVar2 + (uVar3 < uVar6 ||
                                     uVar3 - uVar6 < (ulonglong)(uVar4 < uVar6 || bVar1)))),
                    (u128 *)((int)uVar3 - (uVar2 + (uVar4 < uVar6 || bVar1))),
                    (u128 *)((int)uVar4 - (uVar2 + (uVar5 < uVar6))),(__u128)((int)uVar5 - uVar2));
  return (i128 *)((local_18 ^ uVar2) -
                 (uVar2 + ((local_14 ^ uVar6) < uVar6 ||
                          (local_14 ^ uVar6) - uVar6 <
                          (ulonglong)
                          ((local_10 ^ uVar6) < uVar6 ||
                          (local_10 ^ uVar6) - uVar6 < (ulonglong)((local_c ^ uVar6) < uVar6)))));
}

