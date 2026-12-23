
undefined8 FUN_100269e2(uint param_1,uint param_2)

{
  undefined4 uVar1;
  int iVar2;
  undefined4 uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  
  uVar1 = 0;
  if ((int)param_2 < 0) {
    return 0;
  }
  uVar6 = (param_2 & 0x7fffffff) >> 0x14;
  uVar3 = 0;
  if (0x3fe < uVar6) {
    if (0xffffffbf < uVar6 - 0x43f) {
      uVar7 = param_2 & 0xfffff | 0x100000;
      if (uVar6 < 0x433) {
        uVar4 = 0x33 - (param_2 >> 0x14) & 0x3f;
        uVar6 = param_1 >> uVar4 | uVar7 << (0x20 - uVar4 & 0xff);
        uVar5 = uVar7 >> uVar4;
        if (-1 < (int)(uVar4 - 0x20)) {
          uVar6 = uVar7 >> (uVar4 - 0x20 & 0xff);
          uVar5 = 0;
        }
        return CONCAT44(uVar5,uVar6);
      }
      uVar4 = (param_2 >> 0x14) + 0xd & 0x3f;
      uVar6 = uVar7 << uVar4 | param_1 >> (0x20 - uVar4 & 0xff);
      iVar2 = param_1 << uVar4;
      if (-1 < (int)(uVar4 - 0x20)) {
        uVar6 = param_1 << (uVar4 - 0x20 & 0xff);
        iVar2 = 0;
      }
      return CONCAT44(uVar6,iVar2);
    }
    uVar1 = 0xffffffff;
    uVar3 = 0xffffffff;
  }
  return CONCAT44(uVar3,uVar1);
}

