
int nested_switch(int a,int b)

{
  int local_4;
  
  if (a == 0) {
    local_4 = b;
  }
  else if (a == 1) {
    if (b == 0) {
      local_4 = 10;
    }
    else if (b == 1) {
      local_4 = 0xb;
    }
    else if (b == 2) {
      local_4 = 0xc;
    }
    else {
      local_4 = 0x13;
    }
  }
  else if (a == 2) {
    local_4 = b << 1;
  }
  else if (a == 3) {
    local_4 = b + 0x1e;
  }
  else if (a == 5) {
    local_4 = b + -5;
  }
  else {
    local_4 = -1;
  }
  return local_4;
}

