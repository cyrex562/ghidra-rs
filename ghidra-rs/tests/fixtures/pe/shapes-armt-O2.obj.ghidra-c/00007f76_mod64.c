
undefined8 mod64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  code *pcVar1;
  undefined4 extraout_r2;
  undefined4 extraout_r3;
  
  if (param_3 != 0 || param_4 != 0) {
    if (param_3 == 0 && param_4 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x7f9e);
      (*pcVar1)();
    }
    __rt_udiv64(param_3,param_4,param_1,param_2);
    param_1 = extraout_r2;
    param_2 = extraout_r3;
  }
  return CONCAT44(param_2,param_1);
}

