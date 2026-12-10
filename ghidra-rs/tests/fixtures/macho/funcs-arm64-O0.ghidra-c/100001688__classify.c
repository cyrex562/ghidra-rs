
undefined4 _classify(int param_1)

{
  undefined4 local_4;
  
  if (param_1 == 0) {
    local_4 = 10;
  }
  else if (param_1 == 1) {
    local_4 = 0x15;
  }
  else if (param_1 == 2) {
    local_4 = 0x20;
  }
  else if (param_1 == 3) {
    local_4 = 0x2b;
  }
  else if (param_1 == 4) {
    local_4 = 0x36;
  }
  else if (param_1 == 5) {
    local_4 = 0x41;
  }
  else if (param_1 == 6) {
    local_4 = 0x4c;
  }
  else {
    local_4 = 0xffffffff;
  }
  return local_4;
}

