
int dispatch_offset(undefined4 param_1,undefined4 param_2)

{
  int iVar1;
  int iVar2;
  
  switch(param_1) {
  case 10:
    iVar1 = act0(param_2);
    break;
  case 0xb:
    iVar1 = act1(param_2);
    break;
  case 0xc:
    iVar1 = act2(param_2);
    break;
  case 0xd:
    iVar2 = act1(param_2);
    iVar1 = act2(param_2);
    iVar1 = iVar1 + iVar2;
    break;
  case 0xe:
    iVar1 = act4(param_2);
    break;
  case 0xf:
    iVar1 = act5(param_2);
    break;
  case 0x10:
    iVar1 = act8(param_2);
    break;
  case 0x11:
    iVar1 = act9(param_2);
    break;
  case 0x12:
    iVar1 = act0(param_2);
    iVar2 = act9(param_2);
    iVar1 = iVar1 - iVar2;
    break;
  default:
    iVar1 = 0;
  }
  return iVar1;
}

