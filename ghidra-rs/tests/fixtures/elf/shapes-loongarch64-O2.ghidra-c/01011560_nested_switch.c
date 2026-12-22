
ulong nested_switch(undefined8 param_1,ulong param_2)

{
  int iVar1;
  
  iVar1 = (int)param_2;
  switch(param_1) {
  case 0:
    break;
  case 1:
    param_2 = (ulong)(param_2 < 3) * (long)(iVar1 + 10) | (ulong)(param_2 >= 3) * 0x13;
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

