
/* WARNING: Unknown calling convention */

int nested_switch(int a,int b)

{
  int iVar1;
  
  switch(a) {
  case 0:
    goto switchD_000122a1_caseD_0;
  case 1:
    iVar1 = 0x13;
    if ((uint)b < 3) {
      iVar1 = b + 10;
    }
    return iVar1;
  case 2:
    return b * 2;
  case 3:
    return b + 0x1e;
  default:
    b = -1;
switchD_000122a1_caseD_0:
    return b;
  case 5:
    return b + -5;
  }
}

