
uint nested_switch(undefined4 param_1,uint param_2)

{
  uint uVar1;
  
  switch(param_1) {
  case 0:
    return param_2;
  case 1:
    break;
  case 2:
    return param_2 * 2;
  case 3:
    return param_2 + 0x1e;
  default:
    return 0xffffffff;
  case 5:
    return param_2 - 5;
  }
  uVar1 = param_2 + 10;
  if (2 < param_2) {
    uVar1 = 0x13;
  }
  return uVar1;
}

