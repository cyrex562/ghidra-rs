
uint FUN_1400019f0(undefined4 param_1,uint param_2,uint param_3)

{
  uint local_14;
  
  switch(param_1) {
  case 0:
    local_14 = param_2 + param_3;
    break;
  case 1:
    local_14 = param_2 - param_3;
    break;
  case 2:
    local_14 = param_2 * param_3;
    break;
  case 3:
    if (param_3 == 0) {
      local_14 = 0;
    }
    else {
      local_14 = (int)param_2 / (int)param_3;
    }
    break;
  case 4:
    local_14 = param_2 & param_3;
    break;
  case 5:
    local_14 = param_2 | param_3;
    break;
  case 6:
    local_14 = param_2 ^ param_3;
    break;
  case 7:
    local_14 = param_2 << ((byte)param_3 & 0xf);
    break;
  case 8:
    local_14 = (int)param_2 >> ((byte)param_3 & 0xf);
    break;
  case 9:
    local_14 = -param_2;
    break;
  case 10:
    local_14 = ~param_2;
    break;
  default:
    local_14 = 0;
  }
  return local_14;
}

