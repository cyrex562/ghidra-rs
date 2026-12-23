
void FUN_1002b140(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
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
      uVar3 = param_6 << uVar2 | param_5 >> (0x20 - uVar2 & 0xff);
      uVar4 = uVar2 - 0x20;
      if (-1 < (int)uVar4) {
        uVar3 = param_5 << (uVar4 & 0xff);
      }
      uVar2 = param_5 << uVar2;
      param_5 = param_5 >> (param_7 & 0xff) | param_6 << (0x20 - param_7 & 0xff);
      uVar1 = param_3 >> (param_7 & 0xff) | param_4 << (0x20 - param_7 & 0xff);
      if (-1 < (int)uVar4) {
        uVar2 = 0;
      }
      uVar4 = param_7 - 0x20;
      bVar5 = -1 < (int)uVar4;
      if (bVar5) {
        param_5 = param_6 >> (uVar4 & 0xff);
        uVar1 = param_4 >> (uVar4 & 0xff);
      }
      param_6 = param_6 >> (param_7 & 0xff);
      param_3 = uVar1 | uVar2;
      uVar2 = param_4 >> (param_7 & 0xff);
      if (bVar5) {
        uVar2 = 0;
      }
      param_4 = uVar3 | uVar2;
      if (bVar5) {
        param_6 = 0;
      }
    }
  }
  else {
    uVar2 = param_7 & 0x3f;
    param_4 = param_6 >> uVar2;
    param_3 = param_6 << (0x20 - uVar2 & 0xff) | param_5 >> uVar2;
    param_5 = 0;
    if (-1 < (int)(uVar2 - 0x20)) {
      param_3 = param_6 >> (uVar2 - 0x20 & 0xff);
      param_4 = 0;
    }
    param_6 = 0;
  }
  *param_1 = param_3;
  param_1[1] = param_4;
  param_1[2] = param_5;
  param_1[3] = param_6;
  return;
}

