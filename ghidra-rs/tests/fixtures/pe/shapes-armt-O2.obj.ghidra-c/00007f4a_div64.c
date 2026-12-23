
undefined4 div64(undefined4 param_1,undefined4 param_2,int param_3,int param_4)

{
  code *pcVar1;
  undefined4 uVar2;
  
  if (param_3 == 0 && param_4 == 0) {
    uVar2 = 0;
  }
  else {
    if (param_3 == 0 && param_4 == 0) {
                    /* WARNING: Does not return */
      pcVar1 = (code *)software_udf(0xf9,0x7f74);
      (*pcVar1)();
    }
    uVar2 = __rt_sdiv64(param_3,param_4,param_1,param_2);
  }
  return uVar2;
}

