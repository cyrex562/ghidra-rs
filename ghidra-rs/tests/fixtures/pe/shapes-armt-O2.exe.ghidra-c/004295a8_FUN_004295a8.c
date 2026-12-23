
uint FUN_004295a8(uint param_1,uint param_2,uint param_3)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  
  uVar5 = param_3 & 0x7fff;
  uVar4 = param_2 & 0x7fffffff;
  if ((uVar5 - 0x3f81 & 0xffff) < (uVar5 - 0x407f & 0xffff)) {
    uVar6 = param_3 << 0x17 | uVar4 >> 8;
    uVar5 = param_2 & 0xff;
    if (uVar5 < 0x80 || 0x80 - uVar5 < (uint)(param_1 == 0)) {
      uVar6 = uVar6 + 0x40000000;
      if (param_1 == 0 && uVar5 == 0x80) {
        uVar6 = uVar6 + (uVar4 >> 8 & 1);
      }
    }
    else {
      uVar6 = uVar6 + 0x40000001;
    }
  }
  else if ((uVar5 == 0x7fff) && (param_1 != 0 || uVar4 != 0)) {
    uVar6 = param_2 >> 8 | 0x7fc00000;
  }
  else if (uVar5 < 0x407f) {
    if (uVar5 < 0x3f41) {
      uVar6 = 0;
    }
    else {
      uVar6 = -param_3 & 0x3f;
      uVar5 = param_1 >> uVar6 | uVar4 << (0x20 - uVar6 & 0xff);
      uVar3 = param_1 >> (0x20 - uVar6 & 0xff) | uVar4 << uVar6;
      uVar2 = uVar6 - 0x20;
      bVar7 = -1 < (int)uVar2;
      if (bVar7) {
        uVar5 = uVar4 >> (uVar2 & 0xff);
        uVar3 = param_1 << (uVar2 & 0xff);
      }
      iVar1 = param_1 << uVar6;
      if (bVar7) {
        iVar1 = 0;
      }
      uVar4 = uVar4 >> uVar6;
      if (bVar7) {
        uVar4 = 0;
      }
      uVar6 = uVar4 >> 8;
      uVar4 = uVar4 & 0xff;
      if (uVar4 < 0x81 && (uint)((iVar1 != 0 || uVar3 != 0) || uVar5 != 0) <= uVar4 - 0x80) {
        if (((iVar1 == 0 && uVar3 == 0) && uVar5 == 0) && uVar4 == 0x80) {
          uVar6 = uVar6 + (uVar6 & 1);
        }
      }
      else {
        uVar6 = uVar6 + 1;
      }
    }
  }
  else {
    uVar6 = 0x7f800000;
  }
  return uVar6 | (param_3 & 0x8000) << 0x10;
}

