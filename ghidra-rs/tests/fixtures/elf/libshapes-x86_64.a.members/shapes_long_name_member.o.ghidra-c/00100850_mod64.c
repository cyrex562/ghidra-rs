
ulong mod64(ulong param_1,ulong param_2)

{
  if (param_2 != 0) {
    if ((param_1 | param_2) >> 0x20 == 0) {
      return (param_1 & 0xffffffff) % (param_2 & 0xffffffff);
    }
    param_1 = param_1 % param_2;
  }
  return param_1;
}

