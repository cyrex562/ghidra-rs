
uint __cdecl nested_switch(undefined4 param_1,uint param_2)

{
  uint uVar1;
  
                    /* 0x16c0  26  nested_switch */
  switch(param_1) {
  case 0:
    goto switchD_100016ce_caseD_0;
  case 1:
    uVar1 = 0x13;
    if (param_2 < 3) {
      uVar1 = param_2 + 10;
    }
    return uVar1;
  case 2:
    return param_2 * 2;
  case 3:
    return param_2 + 0x1e;
  default:
    param_2 = 0xffffffff;
switchD_100016ce_caseD_0:
    return param_2;
  case 5:
    return param_2 - 5;
  }
}

