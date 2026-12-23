
uint dense_switch(undefined4 param_1,uint param_2,uint param_3)

{
  uint uVar1;
  
  uVar1 = 0;
  switch(param_1) {
  case 0:
    uVar1 = param_3 + param_2;
    break;
  case 1:
    return param_2 - param_3;
  case 2:
    return param_3 * param_2;
  case 3:
    if (param_3 != 0) {
      uVar1 = __aeabi_idiv(param_2,param_3);
      return uVar1;
    }
    break;
  case 4:
    return param_3 & param_2;
  case 5:
    return param_3 | param_2;
  case 6:
    return param_3 ^ param_2;
  case 7:
    return param_2 << (param_3 & 0xf);
  case 8:
    return (int)param_2 >> (param_3 & 0xf);
  case 9:
    return -param_2;
  case 10:
    return ~param_2;
  default:
    return 0;
  }
  return uVar1;
}

