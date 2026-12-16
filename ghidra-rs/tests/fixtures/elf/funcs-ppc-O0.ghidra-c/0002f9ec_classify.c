
undefined4 classify(int param_1)

{
  undefined4 local_8;
  
  if (param_1 == 0) {
    local_8 = 10;
  }
  else if (param_1 == 1) {
    local_8 = 0x15;
  }
  else if (param_1 == 2) {
    local_8 = 0x20;
  }
  else if (param_1 == 3) {
    local_8 = 0x2b;
  }
  else if (param_1 == 4) {
    local_8 = 0x36;
  }
  else if (param_1 == 5) {
    local_8 = 0x41;
  }
  else if (param_1 == 6) {
    local_8 = 0x4c;
  }
  else {
    local_8 = 0xffffffff;
  }
  return local_8;
}

