
undefined4 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  undefined4 uVar1;
  
  if (param_3 == 0 && param_4 == 0) {
    return 0;
  }
  uVar1 = __divdi3();
  return uVar1;
}

