
void FUN_1002b202(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  
  uVar1 = (int)param_6 >> 0x1f;
  if ((int)param_7 < 0x40) {
    if (param_7 != 0) {
      uVar3 = -param_7 & 0x3f;
      uVar4 = param_6 << uVar3 | param_5 >> (0x20 - uVar3 & 0xff);
      uVar5 = uVar3 - 0x20;
      if (-1 < (int)uVar5) {
        uVar4 = param_5 << (uVar5 & 0xff);
      }
      uVar3 = param_5 << uVar3;
      param_5 = param_5 >> (param_7 & 0xff) | param_6 << (0x20 - param_7 & 0xff);
      uVar2 = param_3 >> (param_7 & 0xff) | param_4 << (0x20 - param_7 & 0xff);
      if (-1 < (int)uVar5) {
        uVar3 = 0;
      }
      uVar5 = param_7 - 0x20;
      bVar6 = -1 < (int)uVar5;
      if (bVar6) {
        param_5 = (int)param_6 >> (uVar5 & 0xff);
        uVar2 = param_4 >> (uVar5 & 0xff);
      }
      param_3 = uVar2 | uVar3;
      uVar3 = param_4 >> (param_7 & 0xff);
      if (bVar6) {
        uVar3 = 0;
      }
      param_4 = uVar4 | uVar3;
      param_6 = (int)param_6 >> (param_7 & 0xff);
      if (bVar6) {
        param_6 = uVar1;
      }
    }
  }
  else {
    uVar3 = param_7 & 0x3f;
    param_3 = param_6 << (0x20 - uVar3 & 0xff) | param_5 >> uVar3;
    param_4 = (int)param_6 >> uVar3;
    if (-1 < (int)(uVar3 - 0x20)) {
      param_3 = (int)param_6 >> (uVar3 - 0x20 & 0xff);
      param_4 = uVar1;
    }
    param_6 = uVar1;
    param_5 = uVar1;
  }
  *param_1 = param_3;
  param_1[1] = param_4;
  param_1[2] = param_5;
  param_1[3] = param_6;
  return;
}

