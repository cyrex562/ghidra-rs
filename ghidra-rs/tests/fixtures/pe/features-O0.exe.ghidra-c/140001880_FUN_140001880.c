
uint FUN_140001880(undefined4 param_1,uint param_2,uint param_3)

{
  uint local_24;
  uint local_c;
  
  switch(param_1) {
  case 0:
    local_c = param_2 + param_3;
    break;
  case 1:
    local_c = param_2 - param_3;
    break;
  case 2:
    local_c = param_2 * param_3;
    break;
  case 3:
    if (param_3 == 0) {
      local_24 = 0;
    }
    else {
      local_24 = (int)param_2 / (int)param_3;
    }
    local_c = local_24;
    break;
  case 4:
    local_c = param_2 & param_3;
    break;
  case 5:
    local_c = param_2 | param_3;
    break;
  case 6:
    local_c = param_2 ^ param_3;
    break;
  case 7:
    local_c = param_2 << ((byte)param_3 & 0xf);
    break;
  case 8:
    local_c = (int)param_2 >> ((byte)param_3 & 0xf);
    break;
  case 9:
    local_c = -param_2;
    break;
  case 10:
    local_c = param_2 ^ 0xffffffff;
    break;
  default:
    local_c = 0;
  }
  return local_c;
}

