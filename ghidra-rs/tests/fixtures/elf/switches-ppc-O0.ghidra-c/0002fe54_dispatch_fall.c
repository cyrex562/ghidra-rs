
undefined4 dispatch_fall(undefined4 param_1,undefined4 param_2)

{
  undefined4 local_10;
  
  local_10 = param_2;
  switch(param_1) {
  case 0:
    local_10 = act0(param_2);
  case 1:
    local_10 = act1(local_10);
  case 2:
    local_10 = act2(local_10);
    break;
  case 3:
    local_10 = act3(param_2);
  case 4:
    local_10 = act4(local_10);
    break;
  case 5:
    local_10 = act5(param_2);
    break;
  case 6:
    local_10 = act6(param_2);
  case 7:
    local_10 = act7(local_10);
    break;
  default:
    local_10 = act9(param_2);
  }
  return local_10;
}

