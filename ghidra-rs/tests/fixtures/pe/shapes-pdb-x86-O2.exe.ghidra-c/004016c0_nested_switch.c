
int __cdecl nested_switch(int param_1,int param_2)

{
  int iVar1;
  
  switch(param_1) {
  case 0:
    goto switchD_004016ce_caseD_0;
  case 1:
    iVar1 = 0x13;
    if ((uint)param_2 < 3) {
      iVar1 = param_2 + 10;
    }
    return iVar1;
  case 2:
    return param_2 * 2;
  case 3:
    return param_2 + 0x1e;
  default:
    param_2 = -1;
switchD_004016ce_caseD_0:
    return param_2;
  case 5:
    return param_2 + -5;
  }
}

