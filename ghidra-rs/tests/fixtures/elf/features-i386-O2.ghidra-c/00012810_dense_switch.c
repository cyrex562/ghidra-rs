
uint dense_switch(undefined4 param_1,uint param_2,uint param_3)

{
  uint uVar1;
  
  uVar1 = 0;
  switch(param_1) {
  case 0:
    return param_3 + param_2;
  case 1:
    uVar1 = param_2 - param_3;
    break;
  case 2:
    return param_3 * param_2;
  case 3:
    if (param_3 == 0) {
      return 0;
    }
    uVar1 = (int)param_2 / (int)param_3;
    break;
  case 4:
    return param_3 & param_2;
  case 5:
    return param_3 | param_2;
  case 6:
    return param_3 ^ param_2;
  case 7:
    uVar1 = param_2 << ((byte)param_3 & 0xf);
    break;
  case 8:
    uVar1 = (int)param_2 >> ((byte)param_3 & 0xf);
    break;
  case 9:
    uVar1 = -param_2;
    break;
  case 10:
    uVar1 = ~param_2;
  }
  return uVar1;
}

