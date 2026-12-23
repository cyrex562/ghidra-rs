
undefined8 mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  undefined4 extraout_r2;
  undefined4 extraout_r3;
  undefined4 local_20;
  undefined4 local_1c;
  
  if (param_3 == 0 && param_4 == 0) {
    local_20 = param_1;
    local_1c = param_2;
  }
  else {
    __aeabi_uldivmod();
    local_20 = extraout_r2;
    local_1c = extraout_r3;
  }
  return CONCAT44(local_1c,local_20);
}

