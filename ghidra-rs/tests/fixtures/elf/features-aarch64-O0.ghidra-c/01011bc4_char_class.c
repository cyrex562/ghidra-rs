
undefined4 char_class(int param_1)

{
  undefined4 local_4;
  
  if ((param_1 - 9U < 2) || (param_1 == 0x20)) {
    local_4 = 2;
  }
  else if (param_1 - 0x30U < 10) {
    local_4 = 3;
  }
  else if ((((param_1 == 0x61) || (param_1 == 0x65)) || (param_1 == 0x69)) ||
          ((param_1 == 0x6f || (param_1 == 0x75)))) {
    local_4 = 1;
  }
  else {
    local_4 = 0;
  }
  return local_4;
}

