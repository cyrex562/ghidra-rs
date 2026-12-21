
uint nested_switch(undefined4 param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = param_2;
                    /* 0x1710  26  nested_switch */
  switch(param_1) {
  case 0:
    goto switchD_18000172b_caseD_0;
  case 1:
    uVar1 = 0x13;
    if (param_2 < 3) {
      uVar1 = param_2 + 10;
    }
switchD_18000172b_caseD_0:
    return uVar1;
  case 2:
    return param_2 * 2;
  case 3:
    return param_2 + 0x1e;
  default:
    return 0xffffffff;
  case 5:
    return param_2 - 5;
  }
}

