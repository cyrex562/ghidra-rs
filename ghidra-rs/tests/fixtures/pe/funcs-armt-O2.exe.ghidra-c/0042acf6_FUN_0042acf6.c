
void FUN_0042acf6(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  
  if ((int)param_7 < 0x40) {
    if (param_7 != 0) {
      uVar2 = -param_7 & 0x3f;
      uVar3 = param_4 << (0x20 - uVar2 & 0xff) | param_3 >> uVar2;
      uVar1 = uVar2 - 0x20;
      if (-1 < (int)uVar1) {
        uVar3 = param_4 >> (uVar1 & 0xff);
      }
      uVar2 = param_4 >> uVar2;
      if (-1 < (int)uVar1) {
        uVar2 = 0;
      }
      param_4 = param_3 >> (0x20 - param_7 & 0xff) | param_4 << (param_7 & 0xff);
      uVar4 = param_5 >> (0x20 - param_7 & 0xff) | param_6 << (param_7 & 0xff);
      uVar1 = param_7 - 0x20;
      bVar5 = -1 < (int)uVar1;
      if (bVar5) {
        param_4 = param_3 << (uVar1 & 0xff);
        uVar4 = param_5 << (uVar1 & 0xff);
      }
      param_6 = uVar2 | uVar4;
      uVar1 = param_5 << (param_7 & 0xff);
      if (bVar5) {
        uVar1 = 0;
      }
      param_5 = uVar3 | uVar1;
      param_3 = param_3 << (param_7 & 0xff);
      if (bVar5) {
        param_3 = 0;
      }
    }
  }
  else {
    uVar1 = param_7 & 0x3f;
    param_5 = param_3 << uVar1;
    param_6 = param_3 >> (0x20 - uVar1 & 0xff) | param_4 << uVar1;
    if (-1 < (int)(uVar1 - 0x20)) {
      param_6 = param_3 << (uVar1 - 0x20 & 0xff);
      param_5 = 0;
    }
    param_3 = 0;
    param_4 = 0;
  }
  *param_1 = param_3;
  param_1[1] = param_4;
  param_1[2] = param_5;
  param_1[3] = param_6;
  return;
}

