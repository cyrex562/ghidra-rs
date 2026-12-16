
u64 mod64(undefined4 param_1,undefined4 param_2)

{
  longlong in_r5;
  longlong in_r6;
  undefined4 unaff__r31;
  undefined4 in_LR;
  u64 uVar1;
  undefined4 in_stack_00000000;
  undefined4 in_stack_fffffff8;
  
  uVar1 = CONCAT44(param_1,param_2);
  if (in_r6 != 0 || in_r5 != 0) {
    uVar1 = __umoddi3(CONCAT44(in_stack_fffffff8,unaff__r31),CONCAT44(in_stack_00000000,in_LR));
  }
  return uVar1;
}

