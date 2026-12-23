
void FUN_100193c0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5)

{
  bool bVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  uint local_40;
  int iStack_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint uStack_2c;
  uint local_28;
  uint uStack_24;
  
  uVar5 = param_5 & 0x7fff;
  if (uVar5 == 0 && (param_3 == 0 && param_4 == 0)) {
    iStack_3c = 0;
    local_38 = 0;
    local_34 = 0;
  }
  else if (uVar5 == 0x7fff) {
    iStack_3c = param_3 << 0x11;
    local_38 = param_3 >> 0xf | param_4 << 0x11;
    local_34 = param_4 >> 0xf | 0x7fff0000;
  }
  else {
    local_38 = param_3 >> 0xf | param_4 << 0x11;
    if ((int)param_4 < 0) {
      iStack_3c = param_3 << 0x11;
      local_34 = uVar5 << 0x10 | (param_4 & 0x7fff8000) >> 0xf;
    }
    else {
      iStack_3c = param_3 << 0x11;
      local_34 = param_4 >> 0xf;
    }
  }
  local_34 = local_34 | (param_5 & 0x8000) << 0x10;
  local_40 = 0;
  FUN_10018b20(&local_30,&local_40);
  uVar3 = uStack_24 & 0x7fffffff;
  uVar6 = uStack_2c >> 0x11 | local_28 << 0xf;
  uVar5 = uStack_24 << 0xf | local_28 >> 0x11 | 0x80000000;
  if (0x7ffeffff < uVar3 &&
      (uint)(-local_28 < (uint)(-uStack_2c < (uint)(local_30 == 0))) <= 0x7fff0000 - uVar3) {
    uVar2 = 0x7fff;
    goto LAB_100194be;
  }
  uVar4 = uStack_2c & 0x1ffff;
  uVar3 = uVar3 >> 0x10;
  if (uVar4 < 0x10000 || 0x10000 - uVar4 < (uint)(local_30 == 0)) {
    if (uVar4 == 0x10000 && local_30 == 0) {
      uVar4 = uStack_2c >> 0x11 & 1;
      bVar7 = CARRY4(uVar6,uVar4);
      uVar6 = uVar6 + uVar4;
      goto LAB_100194a0;
    }
  }
  else {
    bVar7 = 0xfffffffe < uVar6;
    uVar6 = uVar6 + 1;
LAB_100194a0:
    bVar1 = CARRY4(uVar5,(uint)bVar7);
    uVar5 = uVar5 + bVar7;
    uVar3 = uVar3 + bVar1;
    if (bVar1) {
      uVar5 = uVar5 | 0x80000000;
    }
  }
  uVar2 = (ushort)uVar3;
  if (uVar3 == 0) {
    uVar5 = uVar5 & 0x7fffffff;
    uVar2 = 0;
  }
LAB_100194be:
  *param_1 = uVar6;
  param_1[1] = uVar5;
  if (0x7fffffff < uStack_24) {
    uVar2 = uVar2 | 0x8000;
  }
  *(ushort *)(param_1 + 2) = uVar2;
  return;
}

