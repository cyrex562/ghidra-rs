
int nested_switch(int a,int b)

{
  int iVar1;
  
  switch(a) {
  case 0:
    return b;
  case 1:
    break;
  case 2:
    return b * 2;
  case 3:
    return b + 0x1e;
  default:
    return -1;
  case 5:
    return b + -5;
  }
  iVar1 = b + 10;
  if (2 < (uint)b) {
    iVar1 = 0x13;
  }
  return iVar1;
}

