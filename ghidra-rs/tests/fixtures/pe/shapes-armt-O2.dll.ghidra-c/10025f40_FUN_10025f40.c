
undefined8 FUN_10025f40(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_30 [4];
  undefined4 uStack_20;
  undefined4 local_1c;
  undefined4 uStack_18;
  undefined4 local_14;
  
  uVar2 = 0;
  if ((int)param_4 < 0) {
    uVar3 = 0;
  }
  else {
    uVar1 = (param_4 & 0x7fffffff) >> 0x10;
    uVar3 = 0;
    if (0x3ffe < uVar1) {
      if (uVar1 - 0x403f < 0xffffffc0) {
        uVar2 = 0xffffffff;
        uVar3 = 0xffffffff;
      }
      else {
        local_30[0] = param_1;
        local_30[1] = param_2;
        local_30[2] = param_3;
        local_30[3] = param_4 & 0xffff | 0x10000;
        uStack_20 = 0;
        uVar2 = 0x6f - (param_4 >> 0x10);
        local_14 = 0;
        uVar1 = (uVar2 & 0x7f) >> 5;
        local_1c = 0;
        uStack_18 = 0;
        uVar2 = uVar2 & 0x1f;
        uVar3 = local_30[uVar1 + 1] >> uVar2 | (local_30[uVar1 + 2] << 1) << (uVar2 ^ 0x1f);
        uVar2 = local_30[uVar1] >> uVar2 | (local_30[uVar1 + 1] << 1) << (uVar2 ^ 0x1f);
      }
    }
  }
  return CONCAT44(uVar3,uVar2);
}

