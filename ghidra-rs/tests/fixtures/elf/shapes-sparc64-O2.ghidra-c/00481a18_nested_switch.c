
/* WARNING: Removing unreachable block (ram,0x00481a18) */
/* WARNING: Removing unreachable block (ram,0x00481a98) */

longlong nested_switch(int param_1,uint param_2)

{
  uint uVar1;
  bool bVar2;
  
  if (param_1 < 2) {
    if (param_1 == 0) goto LAB_00481a94;
    if (param_1 == 1) {
      uVar1 = param_2 + 10;
      bVar2 = param_2 < 3;
      param_2 = 0x13;
      if (bVar2) {
        param_2 = uVar1;
      }
      goto LAB_00481a94;
    }
  }
  else {
    if (param_1 == 2) {
      param_2 = param_2 << 1;
      goto LAB_00481a94;
    }
    if (param_1 == 3) {
      param_2 = param_2 + 0x1e;
      goto LAB_00481a94;
    }
    if (param_1 == 5) {
      param_2 = param_2 - 5;
      goto LAB_00481a94;
    }
  }
  param_2 = 0xffffffff;
LAB_00481a94:
  return (longlong)(int)param_2;
}

