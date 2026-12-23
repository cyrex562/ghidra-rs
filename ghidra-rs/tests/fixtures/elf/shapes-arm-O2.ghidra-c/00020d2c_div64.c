
undefined8 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  undefined4 extraout_r0;
  undefined4 extraout_r1;
  
  if (param_3 == 0 && param_4 == 0) {
    return 0;
  }
  __aeabi_ldivmod();
  return CONCAT44(extraout_r1,extraout_r0);
}

