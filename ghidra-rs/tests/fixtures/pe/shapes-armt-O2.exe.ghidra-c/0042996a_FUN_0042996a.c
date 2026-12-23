
uint FUN_0042996a(uint param_1,uint param_2,uint param_3)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  
  uVar6 = param_3 & 0x7fff;
  uVar5 = param_2 & 0x7fffffff;
  if ((uVar6 - 0x3ff1 & 0xffff) < (uVar6 - 0x400f & 0xffff)) {
    uVar6 = param_2 & 0x1fffff;
    uVar2 = param_3 << 10 | uVar5 >> 0x15;
    if (uVar6 < 0x100000 || 0x100000 - uVar6 < (uint)(param_1 == 0)) {
      uVar2 = uVar2 + 0x4000;
      if (param_1 == 0 && uVar6 == 0x100000) {
        uVar2 = uVar2 + (uVar5 >> 0x15 & 1);
      }
    }
    else {
      uVar2 = uVar2 + 0x4001;
    }
  }
  else if ((uVar6 == 0x7fff) && (param_1 != 0 || uVar5 != 0)) {
    uVar2 = param_2 >> 0x15 | 0x7e00;
  }
  else if (uVar6 < 0x400f) {
    if (uVar6 < 0x3fb1) {
      uVar2 = 0;
    }
    else {
      uVar2 = 0x30 - param_3 & 0x3f;
      uVar6 = param_1 >> uVar2 | uVar5 << (0x20 - uVar2 & 0xff);
      uVar4 = param_1 >> (0x20 - uVar2 & 0xff) | uVar5 << uVar2;
      uVar3 = uVar2 - 0x20;
      bVar7 = -1 < (int)uVar3;
      if (bVar7) {
        uVar6 = uVar5 >> (uVar3 & 0xff);
        uVar4 = param_1 << (uVar3 & 0xff);
      }
      iVar1 = param_1 << uVar2;
      if (bVar7) {
        iVar1 = 0;
      }
      uVar5 = uVar5 >> uVar2;
      if (bVar7) {
        uVar5 = 0;
      }
      uVar2 = uVar5 >> 0x15;
      uVar5 = uVar5 & 0x1fffff;
      if (uVar5 < 0x100001 && (uint)(uVar6 != 0 || (iVar1 != 0 || uVar4 != 0)) <= uVar5 - 0x100000)
      {
        if (uVar5 == 0x100000 && (uVar6 == 0 && (iVar1 == 0 && uVar4 == 0))) {
          uVar2 = uVar2 + (uVar2 & 1);
        }
      }
      else {
        uVar2 = uVar2 + 1;
      }
    }
  }
  else {
    uVar2 = 0x7c00;
  }
  return param_3 & 0xffff8000 | uVar2;
}

