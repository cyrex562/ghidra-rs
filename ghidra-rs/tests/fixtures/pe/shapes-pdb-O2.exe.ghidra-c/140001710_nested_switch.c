
int __cdecl nested_switch(int param_1,int param_2)

{
  int iVar1;
  
  iVar1 = param_2;
  switch(param_1) {
  case 0:
    goto switchD_14000172b_caseD_0;
  case 1:
    iVar1 = 0x13;
    if ((uint)param_2 < 3) {
      iVar1 = param_2 + 10;
    }
switchD_14000172b_caseD_0:
    return iVar1;
  case 2:
    return param_2 * 2;
  case 3:
    return param_2 + 0x1e;
  default:
    return -1;
  case 5:
    return param_2 + -5;
  }
}

