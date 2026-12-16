
int nested_switch(int param_1,int param_2)

{
  int local_8;
  
  if (param_1 == 0) {
    local_8 = param_2;
  }
  else if (param_1 == 1) {
    if (param_2 == 0) {
      local_8 = 10;
    }
    else if (param_2 == 1) {
      local_8 = 0xb;
    }
    else if (param_2 == 2) {
      local_8 = 0xc;
    }
    else {
      local_8 = 0x13;
    }
  }
  else if (param_1 == 2) {
    local_8 = param_2 << 1;
  }
  else if (param_1 == 3) {
    local_8 = param_2 + 0x1e;
  }
  else if (param_1 == 5) {
    local_8 = param_2 + -5;
  }
  else {
    local_8 = -1;
  }
  return local_8;
}

