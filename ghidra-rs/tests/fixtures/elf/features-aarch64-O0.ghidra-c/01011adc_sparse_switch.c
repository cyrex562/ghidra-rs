
undefined4 sparse_switch(int param_1)

{
  undefined4 local_4;
  
  if (param_1 == -7) {
    local_4 = 6;
  }
  else if (param_1 == 3) {
    local_4 = 0x1e;
  }
  else if (param_1 == 100) {
    local_4 = 1;
  }
  else if (param_1 == 0x101) {
    local_4 = 2;
  }
  else if (param_1 == 1000) {
    local_4 = 3;
  }
  else if (param_1 == 0x1000) {
    local_4 = 4;
  }
  else if (param_1 == 0x10000) {
    local_4 = 5;
  }
  else {
    local_4 = 0xffffffff;
  }
  return local_4;
}

