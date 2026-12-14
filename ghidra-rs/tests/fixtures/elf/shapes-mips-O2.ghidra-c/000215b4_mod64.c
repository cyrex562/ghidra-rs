
u64 mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  u64 uVar1;
  
  uVar1 = CONCAT44(param_2,param_1);
  if (param_3 != 0 || param_4 != 0) {
    uVar1 = __umoddi3(CONCAT44(param_2,param_1),CONCAT44(param_4,param_3));
  }
  return uVar1;
}

