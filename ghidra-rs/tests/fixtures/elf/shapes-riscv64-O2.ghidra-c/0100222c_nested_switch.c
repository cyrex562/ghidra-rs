
ulong nested_switch(undefined8 param_1,ulong param_2)

{
  int iVar1;
  
  gp = &__global_pointer_;
  iVar1 = (int)param_2;
  switch(param_1) {
  case 0:
    break;
  case 1:
    if (param_2 < 3) {
      param_2 = (ulong)(iVar1 + 10);
    }
    else {
      param_2 = 0x13;
    }
    break;
  case 2:
    param_2 = (ulong)(iVar1 << 1);
    break;
  case 3:
    param_2 = (ulong)(iVar1 + 0x1e);
    break;
  default:
    param_2 = 0xffffffffffffffff;
    break;
  case 5:
    param_2 = (ulong)(iVar1 + -5);
  }
  return param_2;
}

