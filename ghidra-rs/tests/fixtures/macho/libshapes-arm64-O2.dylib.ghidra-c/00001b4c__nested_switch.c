
ulong _nested_switch(int param_1,ulong param_2)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (uint)param_2;
  if (param_1 < 2) {
    if (param_1 == 0) {
      return param_2;
    }
    if (param_1 == 1) {
      uVar2 = uVar1 + 10;
      if (2 < uVar1) {
        uVar2 = 0x13;
      }
      return (ulong)uVar2;
    }
  }
  else {
    if (param_1 == 2) {
      return (ulong)(uVar1 << 1);
    }
    if (param_1 == 3) {
      return (ulong)(uVar1 + 0x1e);
    }
    if (param_1 == 5) {
      return (ulong)(uVar1 - 5);
    }
  }
  return 0xffffffff;
}

