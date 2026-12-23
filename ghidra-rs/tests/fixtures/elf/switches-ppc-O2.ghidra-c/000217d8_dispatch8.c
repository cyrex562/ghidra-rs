
undefined4 dispatch8(undefined4 param_1,undefined4 param_2)

{
  undefined4 uVar1;
  
  switch(param_1) {
  case 0:
    uVar1 = act0(param_2);
    break;
  case 1:
    uVar1 = act1(param_2);
    break;
  case 2:
    uVar1 = act2(param_2);
    break;
  case 3:
    uVar1 = act3(param_2);
    break;
  case 4:
    uVar1 = act4(param_2);
    break;
  case 5:
    uVar1 = act5(param_2);
    break;
  case 6:
    uVar1 = act6(param_2);
    break;
  case 7:
    uVar1 = act7(param_2);
    break;
  default:
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

