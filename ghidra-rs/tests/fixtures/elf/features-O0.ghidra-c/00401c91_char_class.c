
undefined8 char_class(int param_1)

{
  undefined8 uVar1;
  
  if (param_1 == 0x75) {
LAB_00401cfa:
    uVar1 = 1;
  }
  else {
    if (param_1 < 0x76) {
      if (param_1 == 0x6f) goto LAB_00401cfa;
      if (param_1 < 0x70) {
        if (param_1 == 0x69) goto LAB_00401cfa;
        if (param_1 < 0x6a) {
          if (param_1 == 0x65) goto LAB_00401cfa;
          if (param_1 < 0x66) {
            if (param_1 == 0x61) goto LAB_00401cfa;
            if ((param_1 < 0x62) && (param_1 < 0x3a)) {
              if (0x2f < param_1) {
                return 3;
              }
              if (param_1 < 0xb) {
                if (8 < param_1) {
                  return 2;
                }
              }
              else if (param_1 == 0x20) {
                return 2;
              }
            }
          }
        }
      }
    }
    uVar1 = 0;
  }
  return uVar1;
}

