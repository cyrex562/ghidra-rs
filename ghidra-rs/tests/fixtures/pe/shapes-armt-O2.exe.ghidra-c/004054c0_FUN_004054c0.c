
/* WARNING: Removing unreachable block (ram,0x00405630) */
/* WARNING: Removing unreachable block (ram,0x0040562a) */
/* WARNING: Removing unreachable block (ram,0x00405636) */
/* WARNING: Removing unreachable block (ram,0x00405648) */

void FUN_004054c0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5)

{
  uint uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_74 [9];
  uint local_50;
  uint uStack_4c;
  uint local_48 [9];
  
  uVar5 = param_5 & 0x7fff;
  if (uVar5 == 0 && (param_3 == 0 && param_4 == 0)) {
    uVar6 = 0;
    uVar7 = 0;
    uVar5 = 0;
  }
  else {
    if (uVar5 == 0x7fff) {
      uVar7 = param_3 >> 0xf | param_4 << 0x11;
      uVar5 = param_4 >> 0xf | 0x7fff0000;
    }
    else {
      if (-1 < (int)param_4) {
        uVar7 = param_3 >> 0xf | param_4 << 0x11;
        uVar6 = param_3 << 0x11;
        uVar5 = param_4 >> 0xf;
        goto LAB_0040552c;
      }
      uVar7 = param_3 >> 0xf | param_4 << 0x11;
      uVar5 = uVar5 << 0x10 | (param_4 & 0x7fff8000) >> 0xf;
    }
    uVar6 = param_3 << 0x11;
  }
LAB_0040552c:
  uVar1 = uVar5 >> 0x10;
  uVar5 = uVar5 | (param_5 & 0x8000) << 0x10;
  if (uVar1 < 0x406f) {
    local_74[1] = 0xffffffff;
    local_74[2] = 0xffffffff;
    local_74[0] = 0xffffffff;
    uVar3 = uVar1 - 0x3fef;
    local_74[5] = 0;
    local_74[6] = 0;
    local_74[3] = 0;
    local_74[4] = 0;
    if (uVar1 < 0x3fff) {
      uVar3 = 1;
    }
    uVar1 = (uVar3 & 0x7f) >> 5;
    uVar3 = uVar3 & 0x1f;
    uVar8 = local_74[uVar1 + 2] >> uVar3;
    uVar4 = local_74[uVar1 + 1] >> uVar3 | (local_74[uVar1 + 2] << 1) << (uVar3 ^ 0x1f);
    uVar1 = local_74[uVar1] >> uVar3 | (local_74[uVar1 + 1] << 1) << (uVar3 ^ 0x1f);
    if (((uVar1 & uVar6) != 0 || (uVar8 & uVar5) != 0) || (uVar4 & uVar7) != 0) {
      local_48[0] = 0;
      local_48[1] = 0;
      local_48[2] = 0;
      local_48[3] = 0x40770000;
      local_74[7] = 0;
      local_74[8] = uVar6;
      local_50 = uVar7;
      uStack_4c = uVar5;
      FUN_004201e0(local_48 + 4,local_74 + 7,local_48);
      uVar6 = uVar6 & ~uVar1;
      uVar5 = uVar5 & ~uVar8;
      uVar7 = uVar7 & ~uVar4;
    }
  }
  uVar1 = uVar5 << 0xf | uVar7 >> 0x11 | 0x80000000;
  uVar3 = uVar5 & 0x7fffffff;
  if (uVar3 < 0x7fff0000 || 0x7fff0000 - uVar3 < (uint)(-uVar7 < (uint)(uVar6 == 0))) {
    uVar2 = (ushort)(uVar3 >> 0x10);
    if (uVar3 >> 0x10 == 0) {
      uVar1 = uVar5 << 0xf & 0x7fffffff | uVar7 >> 0x11;
      uVar2 = 0;
    }
  }
  else {
    uVar2 = 0x7fff;
  }
  *param_1 = uVar6 >> 0x11 | uVar7 << 0xf;
  param_1[1] = uVar1;
  if (0x7fffffff < uVar5) {
    uVar2 = uVar2 | 0x8000;
  }
  *(ushort *)(param_1 + 2) = uVar2;
  return;
}

