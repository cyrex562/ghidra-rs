
undefined4 char_class(undefined4 param_1)

{
  undefined4 uVar1;
  
  uVar1 = 1;
  switch(param_1) {
  case 9:
  case 10:
  case 0x20:
    return 2;
  default:
    uVar1 = 0;
switchD_00012936_caseD_61:
    return uVar1;
  case 0x30:
  case 0x31:
  case 0x32:
  case 0x33:
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
    return 3;
  case 0x61:
  case 0x65:
  case 0x69:
  case 0x6f:
  case 0x75:
    goto switchD_00012936_caseD_61;
  }
}

