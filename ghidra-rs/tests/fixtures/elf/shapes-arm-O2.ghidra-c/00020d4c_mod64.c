
undefined8 mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  undefined4 extraout_r2;
  undefined4 extraout_r3;
  
  if (param_3 == 0 && param_4 == 0) {
    return CONCAT44(param_2,param_1);
  }
  __aeabi_uldivmod();
  return CONCAT44(extraout_r3,extraout_r2);
}

