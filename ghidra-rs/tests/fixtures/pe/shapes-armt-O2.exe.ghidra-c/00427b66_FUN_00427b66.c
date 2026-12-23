
undefined8 FUN_00427b66(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint local_38 [4];
  undefined4 local_28;
  undefined4 uStack_24;
  undefined4 local_20;
  undefined4 uStack_1c;
  
  uVar4 = (param_4 & 0x7fffffff) >> 0x10;
  if (uVar4 < 0x3fff) {
    uVar4 = 0;
    uVar1 = 0;
  }
  else if (uVar4 - 0x403e < 0xffffffc0 || uVar4 == 0x3ffe) {
    uVar4 = ~((int)param_4 >> 0x1f);
    uVar1 = (int)param_4 >> 0x1f ^ 0x7fffffff;
  }
  else {
    local_38[0] = param_1;
    local_38[1] = param_2;
    local_38[2] = param_3;
    local_38[3] = param_4 & 0xffff | 0x10000;
    uVar4 = 0x6f - (param_4 >> 0x10);
    uVar1 = (uVar4 & 0x7f) >> 5;
    local_20 = 0;
    uStack_1c = 0;
    local_28 = 0;
    uStack_24 = 0;
    uVar4 = uVar4 & 0x1f;
    uVar2 = local_38[uVar1] >> uVar4 | (local_38[uVar1 + 1] << 1) << (uVar4 ^ 0x1f);
    uVar3 = local_38[uVar1 + 1] >> uVar4 | (local_38[uVar1 + 2] << 1) << (uVar4 ^ 0x1f);
    uVar4 = -uVar2;
    uVar1 = -(uint)(uVar2 != 0) - uVar3;
    if (param_4 < 0x80000000) {
      uVar4 = uVar2;
      uVar1 = uVar3;
    }
  }
  return CONCAT44(uVar1,uVar4);
}

