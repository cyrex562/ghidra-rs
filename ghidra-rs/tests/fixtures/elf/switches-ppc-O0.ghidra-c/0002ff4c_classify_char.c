
undefined4 classify_char(undefined4 param_1)

{
  undefined4 local_8;
  
  switch(param_1) {
  case 0x61:
  case 0x65:
  case 0x69:
  case 0x6f:
  case 0x75:
    local_8 = act0(param_1);
    break;
  case 0x62:
    local_8 = act1(param_1);
    break;
  case 99:
    local_8 = act2(param_1);
    break;
  case 100:
    local_8 = act3(param_1);
    break;
  case 0x66:
    local_8 = act4(param_1);
    break;
  case 0x67:
    local_8 = act5(param_1);
    break;
  case 0x68:
    local_8 = act6(param_1);
    break;
  case 0x6a:
    local_8 = act7(param_1);
    break;
  default:
    local_8 = act9(param_1);
  }
  return local_8;
}

