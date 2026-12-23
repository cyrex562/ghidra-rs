
void FUN_00415eb0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7,uint param_8,ushort param_9,undefined4 param_10,
                 uint param_11,uint param_12,ushort param_13)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  undefined1 *puVar8;
  bool bVar9;
  undefined1 auStackY_e8 [128];
  uint local_48;
  int iStack_44;
  uint local_40;
  uint local_3c;
  uint local_38;
  uint uStack_34;
  uint local_30;
  uint uStack_2c;
  
  uVar2 = param_5 & 0x7fff;
  if (uVar2 == 0 && (param_3 == 0 && param_4 == 0)) {
    uVar2 = 0;
    puVar8 = (undefined1 *)0x0;
    uVar5 = 0;
  }
  else {
    if (uVar2 == 0x7fff) {
      puVar8 = (undefined1 *)(param_3 >> 0xf | param_4 << 0x11);
      uVar5 = param_4 >> 0xf | 0x7fff0000;
    }
    else {
      if (-1 < (int)param_4) {
        puVar8 = (undefined1 *)(param_3 >> 0xf | param_4 << 0x11);
        uVar2 = param_3 << 0x11;
        uVar5 = param_4 >> 0xf;
        goto LAB_00415f26;
      }
      puVar8 = (undefined1 *)(param_3 >> 0xf | param_4 << 0x11);
      uVar5 = uVar2 << 0x10 | (param_4 & 0x7fff8000) >> 0xf;
    }
    uVar2 = param_3 << 0x11;
  }
LAB_00415f26:
  if ((param_9 & 0x7fff) == 0 && (param_7 == 0 && param_8 == 0)) {
    uVar6 = 0;
    uVar7 = 0;
    uVar3 = 0;
  }
  else if ((param_9 & 0x7fff) == 0x7fff) {
    uVar7 = param_7 >> 0xf | param_8 << 0x11;
    uVar3 = param_8 >> 0xf | 0x7fff0000;
    uVar6 = param_7 << 0x11;
  }
  else if ((int)param_8 < 0) {
    uVar7 = param_7 >> 0xf | param_8 << 0x11;
    uVar6 = param_7 << 0x11;
    uVar3 = (uint)(param_9 & 0x7fff) << 0x10 | (param_8 & 0x7fff8000) >> 0xf;
  }
  else {
    uVar7 = param_7 >> 0xf | param_8 << 0x11;
    uVar6 = param_7 << 0x11;
    uVar3 = param_8 >> 0xf;
  }
  if ((param_13 & 0x7fff) == 0 && (param_11 == 0 && param_12 == 0)) {
    iStack_44 = 0;
    local_40 = 0;
    local_3c = 0;
  }
  else {
    if ((param_13 & 0x7fff) == 0x7fff) {
      local_40 = param_11 >> 0xf | param_12 << 0x11;
      local_3c = param_12 >> 0xf | 0x7fff0000;
    }
    else {
      if (-1 < (int)param_12) {
        local_40 = param_11 >> 0xf | param_12 << 0x11;
        iStack_44 = param_11 << 0x11;
        local_3c = param_12 >> 0xf;
        goto LAB_00415ffc;
      }
      local_40 = param_11 >> 0xf | param_12 << 0x11;
      local_3c = (uint)(param_13 & 0x7fff) << 0x10 | (param_12 & 0x7fff8000) >> 0xf;
    }
    iStack_44 = param_11 << 0x11;
  }
LAB_00415ffc:
  local_48 = 0;
  local_3c = local_3c | (uint)(param_13 & 0x8000) << 0x10;
  FUN_00415390(&local_38,auStackY_e8 + 0x88,0,uVar2,puVar8,uVar5 | (param_5 & 0x8000) << 0x10,0,
               uVar6,uVar7,uVar3 | (uint)(param_9 & 0x8000) << 0x10,&local_48);
  uVar5 = uStack_2c & 0x7fffffff;
  uVar3 = uStack_34 >> 0x11 | local_30 << 0xf;
  uVar2 = uStack_2c << 0xf | local_30 >> 0x11 | 0x80000000;
  if (0x7ffeffff < uVar5 &&
      (uint)(-local_30 < (uint)(-uStack_34 < (uint)(local_38 == 0))) <= 0x7fff0000 - uVar5) {
    uVar4 = 0x7fff;
    goto LAB_004160a0;
  }
  uVar6 = uStack_34 & 0x1ffff;
  uVar5 = uVar5 >> 0x10;
  if (uVar6 < 0x10000 || 0x10000 - uVar6 < (uint)(local_38 == 0)) {
    if (uVar6 == 0x10000 && local_38 == 0) {
      uVar6 = uStack_34 >> 0x11 & 1;
      bVar9 = CARRY4(uVar3,uVar6);
      uVar3 = uVar3 + uVar6;
      goto LAB_00416082;
    }
  }
  else {
    bVar9 = 0xfffffffe < uVar3;
    uVar3 = uVar3 + 1;
LAB_00416082:
    bVar1 = CARRY4(uVar2,(uint)bVar9);
    uVar2 = uVar2 + bVar9;
    uVar5 = uVar5 + bVar1;
    if (bVar1) {
      uVar2 = uVar2 | 0x80000000;
    }
  }
  uVar4 = (ushort)uVar5;
  if (uVar5 == 0) {
    uVar2 = uVar2 & 0x7fffffff;
    uVar4 = 0;
  }
LAB_004160a0:
  *param_1 = uVar3;
  param_1[1] = uVar2;
  if (0x7fffffff < uStack_2c) {
    uVar4 = uVar4 | 0x8000;
  }
  *(ushort *)(param_1 + 2) = uVar4;
  return;
}

