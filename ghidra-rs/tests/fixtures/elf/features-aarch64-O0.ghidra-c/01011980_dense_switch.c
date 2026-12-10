
uint dense_switch(undefined4 param_1,uint param_2,uint param_3)

{
  uint local_1c;
  uint local_4;
  
  switch(param_1) {
  case 0:
    local_4 = param_2 + param_3;
    break;
  case 1:
    local_4 = param_2 - param_3;
    break;
  case 2:
    local_4 = param_2 * param_3;
    break;
  case 3:
    if (param_3 == 0) {
      local_1c = 0;
    }
    else {
      local_1c = 0;
      if (param_3 != 0) {
        local_1c = (int)param_2 / (int)param_3;
      }
    }
    local_4 = local_1c;
    break;
  case 4:
    local_4 = param_2 & param_3;
    break;
  case 5:
    local_4 = param_2 | param_3;
    break;
  case 6:
    local_4 = param_2 ^ param_3;
    break;
  case 7:
    local_4 = param_2 << (ulong)(param_3 & 0xf);
    break;
  case 8:
    local_4 = (int)param_2 >> (param_3 & 0xf);
    break;
  case 9:
    local_4 = -param_2;
    break;
  case 10:
    local_4 = ~param_2;
    break;
  default:
    local_4 = 0;
  }
  return local_4;
}

