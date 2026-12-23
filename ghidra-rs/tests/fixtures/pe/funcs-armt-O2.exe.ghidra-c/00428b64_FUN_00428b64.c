
uint FUN_00428b64(uint param_1,uint param_2,uint param_3)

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
  if ((uVar5 - 0x3c01 & 0xffff) < (uVar5 - 0x43ff & 0xffff)) {
    uVar4 = param_1 >> 0xb | param_2 << 0x15;
    if ((param_1 & 0x7ff) < 0x401) {
      if ((param_1 & 0x7ff) == 0x400) {
        uVar4 = uVar4 + (param_1 >> 0xb & 1);
      }
    }
    else {
      uVar4 = uVar4 + 1;
    }
  }
  else if ((uVar5 == 0x7fff) && (param_1 != 0 || uVar4 != 0)) {
    uVar4 = param_1 >> 0xb | param_2 << 0x15;
  }
  else if (uVar5 < 0x43ff) {
    if (uVar5 < 0x3bc1) {
      uVar4 = 0;
    }
    else {
      uVar2 = -param_3 & 0x3f;
      uVar5 = uVar4 << (0x20 - uVar2 & 0xff) | param_1 >> uVar2;
      uVar3 = param_1 >> (0x20 - uVar2 & 0xff) | uVar4 << uVar2;
      uVar6 = uVar2 - 0x20;
      bVar7 = -1 < (int)uVar6;
      if (bVar7) {
        uVar5 = uVar4 >> (uVar6 & 0xff);
        uVar3 = param_1 << (uVar6 & 0xff);
      }
      iVar1 = param_1 << uVar2;
      if (bVar7) {
        iVar1 = 0;
      }
      uVar4 = uVar4 >> uVar2;
      if (bVar7) {
        uVar4 = 0;
      }
      uVar4 = uVar5 >> 0xb | uVar4 << 0x15;
      uVar2 = (uint)(iVar1 != 0 || uVar3 != 0) | uVar5 & 0x7ff;
      if (uVar2 < 0x401) {
        if (uVar2 == 0x400) {
          uVar4 = uVar4 + (uVar5 >> 0xb & 1);
        }
      }
      else {
        uVar4 = uVar4 + 1;
      }
    }
  }
  else {
    uVar4 = 0;
  }
  return uVar4;
}

