
undefined8 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  undefined4 extraout_r0;
  undefined4 extraout_r1;
  undefined4 local_20;
  undefined4 local_1c;
  
  if (param_3 == 0 && param_4 == 0) {
    local_20 = 0;
    local_1c = 0;
  }
  else {
    __aeabi_ldivmod();
    local_20 = extraout_r0;
    local_1c = extraout_r1;
  }
  return CONCAT44(local_1c,local_20);
}

