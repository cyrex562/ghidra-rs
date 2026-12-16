
i128 * __absvti2(i128 *__return_storage_ptr__,i128 *a)

{
  bool bVar1;
  u128 *b_;
  u128 *a_;
  undefined8 in_r0;
  undefined4 in_register_00000018;
  ulonglong uVar2;
  longlong lVar3;
  u128 *__return_storage_ptr___00;
  undefined4 in_register_00000020;
  ulonglong uVar4;
  ulonglong in_r5;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong in_r6;
  ulonglong uVar7;
  i128 *piStack_48;
  
                    /* Unresolved local var: i128 x@[???]
                       Unresolved local var: u128 N@[???] */
  uVar7 = (ulonglong)((int)__return_storage_ptr__ >> 0x1f);
  uVar5 = in_r5 ^ uVar7;
  uVar4 = CONCAT44(in_register_00000020,a) ^ uVar7;
  bVar1 = uVar5 - uVar7 < (ulonglong)((in_r6 ^ uVar7) < uVar7);
  uVar2 = (CONCAT44(in_register_00000018,__return_storage_ptr__) ^ uVar7) -
          (uVar7 + (uVar4 < uVar7 || uVar4 - uVar7 < (ulonglong)(uVar5 < uVar7 || bVar1)));
  if (-1 < (longlong)uVar2) {
    return (i128 *)uVar2;
  }
  trapWord(0x1f,in_r0,in_r0);
  b_ = (u128 *)((int)(i128 *)uVar2 >> 0x1f);
  uVar6 = (ulonglong)(int)b_;
  uVar2 = (uVar2 ^ uVar6) - (uVar6 + ((uVar4 - (uVar7 + (uVar5 < uVar7 || bVar1)) ^ uVar6) < uVar6))
  ;
  if (-1 < (longlong)uVar2) {
    return (i128 *)uVar2;
  }
  trapWord(0x1f,in_r0,in_r0);
  a_ = (u128 *)((int)(i128 *)uVar2 >> 0x1f);
  lVar3 = (uVar2 ^ (longlong)(int)a_) - (longlong)(int)a_;
  __return_storage_ptr___00 = (u128 *)lVar3;
  if (lVar3 < 0) {
    trapWord(0x1f,in_r0,in_r0);
    udivmod__func_180(__return_storage_ptr___00,a_,b_,
                      (__u128)((int)(in_r6 ^ uVar7) - ((int)__return_storage_ptr__ >> 0x1f)));
    return piStack_48;
  }
  return (i128 *)__return_storage_ptr___00;
}

