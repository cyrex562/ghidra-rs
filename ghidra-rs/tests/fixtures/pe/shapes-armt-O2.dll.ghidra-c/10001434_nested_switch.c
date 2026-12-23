
uint nested_switch(undefined4 param_1,uint param_2)

{
  uint uVar1;
  
  uVar1 = param_2;
                    /* 0x1435  26  nested_switch */
  switch(param_1) {
  case 0:
    break;
  case 1:
    uVar1 = 0x13;
    if (param_2 < 3) {
      uVar1 = param_2 + 10;
    }
    break;
  case 2:
    uVar1 = param_2 << 1;
    break;
  case 3:
    uVar1 = param_2 + 0x1e;
    break;
  default:
    uVar1 = 0xffffffff;
    break;
  case 5:
    uVar1 = param_2 - 5;
  }
  return uVar1;
}

