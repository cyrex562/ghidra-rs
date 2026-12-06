
ulonglong FUN_1400015a0(undefined4 param_1,uint param_2,uint param_3)

{
  uint uVar1;
  
  switch(param_1) {
  case 0:
    uVar1 = param_3 + param_2;
    break;
  case 1:
    uVar1 = param_2 - param_3;
    goto LAB_140001608;
  case 2:
    uVar1 = param_3 * param_2;
    break;
  case 3:
    if (param_3 == 0) {
      return 0;
    }
    return (longlong)(int)param_2 / (longlong)(int)param_3 & 0xffffffff;
  case 4:
    uVar1 = param_3 & param_2;
    break;
  case 5:
    uVar1 = param_3 | param_2;
    break;
  case 6:
    uVar1 = param_3 ^ param_2;
    break;
  case 7:
    uVar1 = param_2 << ((byte)param_3 & 0xf);
    goto LAB_140001608;
  case 8:
    uVar1 = (int)param_2 >> ((byte)param_3 & 0xf);
    goto LAB_140001608;
  case 9:
    uVar1 = -param_2;
    goto LAB_140001608;
  case 10:
    uVar1 = ~param_2;
LAB_140001608:
    return (ulonglong)uVar1;
  default:
    return 0;
  }
  return (ulonglong)uVar1;
}

