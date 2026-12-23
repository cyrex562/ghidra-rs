
uint nested_switch(undefined4 param_1,uint param_2)

{
  uint uVar1;
  
  switch(param_1) {
  case 0:
    goto switchD_00020a30_caseD_0;
  case 1:
    uVar1 = 0x13;
    if (param_2 < 3) {
      uVar1 = param_2 + 10;
    }
    return uVar1;
  case 2:
    return param_2 << 1;
  case 3:
    return param_2 + 0x1e;
  default:
    param_2 = 0xffffffff;
switchD_00020a30_caseD_0:
    return param_2;
  case 5:
    return param_2 - 5;
  }
}

