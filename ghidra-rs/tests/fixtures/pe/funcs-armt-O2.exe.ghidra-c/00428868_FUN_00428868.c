
uint FUN_00428868(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 + 0xc7800000 < uVar1 + 0xb8800000) {
    uVar3 = uVar1 >> 0xd;
    if ((param_1 & 0x1fff) < 0x1001) {
      uVar2 = (uVar1 >> 0xd) + 0x4000;
      if ((param_1 & 0x1fff) == 0x1000) {
        uVar2 = uVar2 + (uVar3 & 1);
      }
      goto LAB_00428918;
    }
    uVar2 = 0x4001;
  }
  else {
    if (0x7f800000 < uVar1) {
      uVar2 = uVar1 >> 0xd & 0x1ff | 0x7e00;
      goto LAB_00428918;
    }
    if (0x477fffff < uVar1) {
      uVar2 = 0x7c00;
      goto LAB_00428918;
    }
    uVar2 = 0x71 - (uVar1 >> 0x17);
    if (0x17 < uVar2) {
      uVar2 = 0;
      goto LAB_00428918;
    }
    uVar4 = (param_1 & 0x7fffff) + 0x800000;
    uVar3 = uVar4 >> (uVar2 & 0xff);
    uVar2 = uVar3 >> 0xd;
    uVar3 = uVar3 & 0x1fff;
    if (uVar4 << ((uVar1 >> 0x17) + 0xf & 0x1f) != 0) {
      uVar3 = uVar3 | 1;
    }
    if (0x1000 < uVar3) {
      uVar2 = uVar2 + 1;
      goto LAB_00428918;
    }
    if (uVar3 != 0x1000) goto LAB_00428918;
    uVar3 = uVar2 & 1;
  }
  uVar2 = uVar2 + uVar3;
LAB_00428918:
  return param_1 >> 0x10 & 0x8000 | uVar2;
}

