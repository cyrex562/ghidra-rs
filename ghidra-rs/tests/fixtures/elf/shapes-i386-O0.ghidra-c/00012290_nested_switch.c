
int nested_switch(undefined4 param_1,int param_2)

{
  int local_8;
  
  switch(param_1) {
  case 0:
    local_8 = param_2;
    break;
  case 1:
    if (param_2 == 0) {
      local_8 = 10;
    }
    else if (param_2 == 1) {
      local_8 = 0xb;
    }
    else if (param_2 == 2) {
      local_8 = 0xc;
    }
    else {
      local_8 = 0x13;
    }
    break;
  case 2:
    local_8 = param_2 << 1;
    break;
  case 3:
    local_8 = param_2 + 0x1e;
    break;
  default:
    local_8 = -1;
    break;
  case 5:
    local_8 = param_2 + -5;
  }
  return local_8;
}

