
u64 __udivdi3(u64 a,u64 b)

{
  __u64 in__r3;
  undefined4 unaff__r31;
  undefined4 in_LR;
  u64 uVar1;
  undefined4 in_stack_00000000;
  undefined4 in_stack_fffffff8;
  
  uVar1 = __udivmoddi4(CONCAT44(in_stack_fffffff8,unaff__r31),CONCAT44(in_stack_00000000,in_LR),
                       in__r3);
  return uVar1;
}

