
undefined4 dispatch8(undefined4 param_1,undefined4 param_2)

{
  undefined4 local_8;
  
  switch(param_1) {
  case 0:
    local_8 = act0(param_2);
    break;
  case 1:
    local_8 = act1(param_2);
    break;
  case 2:
    local_8 = act2(param_2);
    break;
  case 3:
    local_8 = act3(param_2);
    break;
  case 4:
    local_8 = act4(param_2);
    break;
  case 5:
    local_8 = act5(param_2);
    break;
  case 6:
    local_8 = act6(param_2);
    break;
  case 7:
    local_8 = act7(param_2);
    break;
  default:
    local_8 = 0xffffffff;
  }
  return local_8;
}

