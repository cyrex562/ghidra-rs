
i64 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  i64 iVar1;
  
  if (param_3 == 0 && param_4 == 0) {
    return 0;
  }
  iVar1 = __divdi3(CONCAT44(param_2,param_1),CONCAT44(param_4,param_3));
  return iVar1;
}

