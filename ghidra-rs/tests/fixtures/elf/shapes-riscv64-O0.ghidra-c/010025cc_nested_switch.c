
long nested_switch(undefined4 param_1,int param_2)

{
  int local_14;
  
  gp = &__global_pointer_;
  switch(param_1) {
  case 0:
    local_14 = param_2;
    break;
  case 1:
    if (param_2 == 0) {
      local_14 = 10;
    }
    else if (param_2 == 1) {
      local_14 = 0xb;
    }
    else if (param_2 == 2) {
      local_14 = 0xc;
    }
    else {
      local_14 = 0x13;
    }
    break;
  case 2:
    local_14 = param_2 << 1;
    break;
  case 3:
    local_14 = param_2 + 0x1e;
    break;
  default:
    local_14 = -1;
    break;
  case 5:
    local_14 = param_2 + -5;
  }
  return (long)local_14;
}

