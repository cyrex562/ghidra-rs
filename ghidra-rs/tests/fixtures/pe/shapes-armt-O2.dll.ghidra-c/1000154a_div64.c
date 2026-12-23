
undefined4 div64(uint param_1,uint param_2,uint param_3,uint param_4)

{
  code *pcVar1;
  undefined4 uVar2;
  
                    /* 0x154b  9  div64 */
  if (param_3 == 0 && param_4 == 0) {
    uVar2 = 0;
  }
  else {
    if (param_3 == 0 && param_4 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x10001574);
      (*pcVar1)();
    }
    uVar2 = FUN_10003090(param_3,param_4,param_1,param_2);
  }
  return uVar2;
}

