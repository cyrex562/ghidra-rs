
int _nested_switch(int param_1,int param_2)

{
  int local_4;
  
  if (param_1 == 0) {
    local_4 = param_2;
  }
  else if (param_1 == 1) {
    if (param_2 == 0) {
      local_4 = 10;
    }
    else if (param_2 == 1) {
      local_4 = 0xb;
    }
    else if (param_2 == 2) {
      local_4 = 0xc;
    }
    else {
      local_4 = 0x13;
    }
  }
  else if (param_1 == 2) {
    local_4 = param_2 << 1;
  }
  else if (param_1 == 3) {
    local_4 = param_2 + 0x1e;
  }
  else if (param_1 == 5) {
    local_4 = param_2 + -5;
  }
  else {
    local_4 = -1;
  }
  return local_4;
}

