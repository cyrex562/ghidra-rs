
char char_class(int param_1)

{
  char cVar1;
  
  if (param_1 < 0x3a) {
    cVar1 = '\x03';
    if (param_1 < 0x30) {
      if (param_1 < 0xb) {
        return (8 < param_1) * '\x02';
      }
      return (param_1 == 0x20) * '\x02';
    }
  }
  else {
    cVar1 = (0x104111UL >> ((ulong)(param_1 - 0x61U) & 0x3f) & 1) != 0;
    if (0x14 < param_1 - 0x61U) {
      cVar1 = '\0';
    }
  }
  return cVar1;
}

