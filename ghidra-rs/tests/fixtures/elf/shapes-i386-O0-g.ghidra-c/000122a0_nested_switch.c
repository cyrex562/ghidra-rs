
/* WARNING: Unknown calling convention */

int nested_switch(int a,int b)

{
  int local_8;
  
  switch(a) {
  case 0:
    local_8 = b;
    break;
  case 1:
    if (b == 0) {
      local_8 = 10;
    }
    else if (b == 1) {
      local_8 = 0xb;
    }
    else if (b == 2) {
      local_8 = 0xc;
    }
    else {
      local_8 = 0x13;
    }
    break;
  case 2:
    local_8 = b << 1;
    break;
  case 3:
    local_8 = b + 0x1e;
    break;
  default:
    local_8 = -1;
    break;
  case 5:
    local_8 = b + -5;
  }
  return local_8;
}

