
undefined4 FUN_140001970(int param_1)

{
  undefined4 local_c;
  
  if (param_1 == -7) {
    local_c = 6;
  }
  else if (param_1 == 3) {
    local_c = 0x1e;
  }
  else if (param_1 == 100) {
    local_c = 1;
  }
  else if (param_1 == 0x101) {
    local_c = 2;
  }
  else if (param_1 == 1000) {
    local_c = 3;
  }
  else if (param_1 == 0x1000) {
    local_c = 4;
  }
  else if (param_1 == 0x10000) {
    local_c = 5;
  }
  else {
    local_c = 0xffffffff;
  }
  return local_c;
}

