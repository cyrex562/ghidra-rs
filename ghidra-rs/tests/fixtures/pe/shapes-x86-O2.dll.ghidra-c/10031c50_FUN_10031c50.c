
uint __cdecl FUN_10031c50(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = param_1 & 0x7fffffff;
  if (uVar1 + 0xc7800000 < uVar1 + 0xb8800000) {
    uVar1 = uVar1 >> 0xd;
    uVar2 = uVar1 + 0x4000;
    if ((param_1 & 0x1fff) < 0x1001) {
      if ((param_1 & 0x1fff) == 0x1000) {
        uVar2 = uVar2 + (uVar1 & 1);
      }
    }
    else {
      uVar2 = uVar1 + 0x4001;
    }
  }
  else if (uVar1 < 0x7f800001) {
    uVar2 = CONCAT22((short)(uVar1 + 0xc7800000 >> 0x10),0x7c00);
    if (uVar1 < 0x47800000) {
      uVar2 = 0x71 - (uVar1 >> 0x17);
      if (uVar2 < 0x18) {
        uVar3 = param_1 & 0x7fffff | 0x800000;
        uVar2 = uVar3 >> ((byte)uVar2 & 0x1f);
        uVar1 = uVar2 & 0x1fff | (uint)(uVar3 << ((char)(uVar1 >> 0x17) + 0xfU & 0x1f) != 0);
        uVar2 = uVar2 >> 0xd;
        if (uVar1 < 0x1001) {
          if (uVar1 == 0x1000) {
            uVar2 = (uVar2 & 1) + (uVar2 & 0xffff);
          }
        }
        else {
          uVar2 = (uVar2 & 0xffff) + 1;
        }
      }
      else {
        uVar2 = 0;
      }
    }
  }
  else {
    uVar2 = uVar1 >> 0xd & 0x1ff | 0x7e00;
  }
  return uVar2 | param_1 >> 0x10 & 0x8000;
}

