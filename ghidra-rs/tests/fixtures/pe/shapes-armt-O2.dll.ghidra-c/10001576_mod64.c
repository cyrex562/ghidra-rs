
undefined8 mod64(uint param_1,uint param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  uint extraout_r2;
  uint extraout_r3;
  
                    /* 0x1577  24  mod64 */
  if (param_3 != 0 || param_4 != 0) {
    if (param_3 == 0 && param_4 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x1000159e);
      (*pcVar1)();
    }
    FUN_1000307c(param_3,param_4,param_1,param_2);
    param_1 = extraout_r2;
    param_2 = extraout_r3;
  }
  return CONCAT44(param_2,param_1);
}

