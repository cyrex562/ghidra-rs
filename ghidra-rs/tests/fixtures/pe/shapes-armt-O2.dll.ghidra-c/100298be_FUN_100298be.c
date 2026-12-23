
uint FUN_100298be(uint param_1,uint param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar3 = param_2 & 0x7fffffff;
  if (uVar3 + 0xc0f00000 < uVar3 + 0xbf100000) {
    uVar5 = param_2 & 0x3ff;
    if (uVar5 < 0x200 || 0x200 - uVar5 < (uint)(param_1 == 0)) {
      uVar4 = (uVar3 >> 10) + 0x4000;
      if (uVar5 == 0x200 && param_1 == 0) {
        uVar4 = uVar4 + (uVar3 >> 10 & 1);
      }
    }
    else {
      uVar4 = (uVar3 >> 10) + 0x4001;
    }
  }
  else if (uVar3 < 0x7ff00000 || 0x7ff00000 - uVar3 < (uint)(param_1 == 0)) {
    if (uVar3 < 0x40f00000) {
      uVar5 = -(uVar3 >> 0x14) + 0x3f1;
      if (uVar5 < 0x35) {
        uVar1 = (uVar3 >> 0x14) + 0xf & 0x3f;
        uVar6 = param_2 & 0xfffff | 0x100000;
        uVar7 = uVar6 << uVar1 | param_1 >> (0x20 - uVar1 & 0xff);
        uVar4 = uVar1 - 0x20;
        if (-1 < (int)uVar4) {
          uVar7 = param_1 << (uVar4 & 0xff);
        }
        iVar2 = param_1 << uVar1;
        if (-1 < (int)uVar4) {
          iVar2 = 0;
        }
        uVar1 = param_1 >> (uVar5 & 0xff) | uVar6 << (0x20 - uVar5 & 0xff);
        uVar3 = -(uVar3 >> 0x14) + 0x3d1;
        uVar5 = uVar6 >> (uVar5 & 0xff);
        if (-1 < (int)uVar3) {
          uVar1 = uVar6 >> (uVar3 & 0xff);
          uVar5 = 0;
        }
        uVar4 = uVar5 >> 10;
        uVar5 = uVar5 & 0x3ff;
        if (uVar5 < 0x201 && (uint)(uVar1 != 0 || (iVar2 != 0 || uVar7 != 0)) <= uVar5 - 0x200) {
          if (uVar5 == 0x200 && (uVar1 == 0 && (iVar2 == 0 && uVar7 == 0))) {
            uVar4 = uVar4 + (uVar4 & 1);
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
      else {
        uVar4 = 0;
      }
    }
    else {
      uVar4 = 0x7c00;
    }
  }
  else {
    uVar4 = uVar3 >> 10 & 0x1ff | 0x7e00;
  }
  return param_2 >> 0x10 & 0x8000 | uVar4;
}

