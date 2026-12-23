
int dispatch_offset(undefined4 param_1,undefined4 param_2)

{
  int iVar1;
  int local_8;
  
  switch(param_1) {
  case 10:
    local_8 = act0(param_2);
    break;
  case 0xb:
    local_8 = act1(param_2);
    break;
  case 0xc:
    local_8 = act2(param_2);
    break;
  case 0xd:
    local_8 = act1(param_2);
    iVar1 = act2(param_2);
    local_8 = local_8 + iVar1;
    break;
  case 0xe:
    local_8 = act4(param_2);
    break;
  case 0xf:
    local_8 = act5(param_2);
    break;
  case 0x10:
    local_8 = act8(param_2);
    break;
  case 0x11:
    local_8 = act9(param_2);
    break;
  case 0x12:
    local_8 = act0(param_2);
    iVar1 = act9(param_2);
    local_8 = local_8 - iVar1;
    break;
  default:
    local_8 = 0;
  }
  return local_8;
}

