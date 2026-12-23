
uint FUN_10027a40(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint local_30 [4];
  undefined4 local_20;
  undefined4 uStack_1c;
  undefined4 local_18;
  undefined4 uStack_14;
  
  uVar2 = (param_4 & 0x7fffffff) >> 0x10;
  if (uVar2 < 0x3fff) {
    uVar2 = 0;
  }
  else if (uVar2 - 0x401e < 0xffffffe0 || uVar2 == 0x3ffe) {
    uVar2 = (int)param_4 >> 0x1f ^ 0x7fffffff;
  }
  else {
    local_30[0] = param_1;
    local_30[1] = param_2;
    local_30[2] = param_3;
    local_30[3] = param_4 & 0xffff | 0x10000;
    uVar2 = 0x6f - (param_4 >> 0x10);
    uVar1 = (uVar2 & 0x7f) >> 5;
    local_18 = 0;
    uStack_14 = 0;
    local_20 = 0;
    uStack_1c = 0;
    uVar2 = uVar2 & 0x1f;
    uVar2 = (local_30[uVar1 + 1] << 1) << (uVar2 ^ 0x1f) | local_30[uVar1] >> uVar2;
    if (0x7fffffff < param_4) {
      uVar2 = -uVar2;
    }
  }
  return uVar2;
}

