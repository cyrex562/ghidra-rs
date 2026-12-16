
i64 __moddi3(i64 a,i64 b)

{
  uint uVar1;
  uint in__r3;
  ulonglong in_r4;
  ulonglong uVar2;
  u64 in_stack_ffffffe8;
  uint in_stack_fffffff0;
  uint in_stack_fffffff4;
  
                    /* Unresolved local var: i64 abs_a@[???]
                       Unresolved local var: i64 abs_b@[???]
                       Unresolved local var: u64 r@[???] */
  uVar1 = (int)in__r3 >> 0x1f;
  uVar2 = (ulonglong)(int)uVar1;
  __udivmoddi4(in_stack_ffffffe8,CONCAT44(in_stack_fffffff0,in_stack_fffffff4),
               (__u64)((in__r3 ^ uVar1) - (uVar1 + ((in_r4 ^ uVar2) < uVar2))));
  return CONCAT44((int)((in_stack_fffffff0 ^ uVar2) -
                       (uVar2 + ((in_stack_fffffff4 ^ uVar2) < uVar2))),
                  (int)((in_stack_fffffff4 ^ uVar2) - uVar2));
}

