
undefined8 mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  undefined8 uVar1;
  
  if (param_3 == 0 && param_4 == 0) {
    uVar1 = CONCAT44(param_2,param_1);
  }
  else {
    uVar1 = __umoddi3(param_1,param_2,param_3,param_4);
  }
  return uVar1;
}

