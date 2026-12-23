
uint FUN_00426190(uint param_1,undefined4 param_2,undefined4 param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  uint local_30 [4];
  undefined4 uStack_20;
  undefined4 local_1c;
  undefined4 uStack_18;
  undefined4 local_14;
  
  uVar1 = 0;
  if ((-1 < (int)param_4) && (uVar2 = (param_4 & 0x7fffffff) >> 0x10, 0x3ffe < uVar2)) {
    if (uVar2 - 0x401f < 0xffffffe0) {
      uVar1 = 0xffffffff;
    }
    else {
      local_30[0] = param_1;
      local_30[1] = param_2;
      local_30[2] = param_3;
      local_30[3] = param_4 & 0xffff | 0x10000;
      uStack_20 = 0;
      uVar1 = 0x6f - (param_4 >> 0x10);
      local_14 = 0;
      uVar2 = (uVar1 & 0x7f) >> 5;
      local_1c = 0;
      uStack_18 = 0;
      uVar1 = uVar1 & 0x1f;
      uVar1 = local_30[uVar2] >> uVar1 | (local_30[uVar2 + 1] << 1) << (uVar1 ^ 0x1f);
    }
  }
  return uVar1;
}

