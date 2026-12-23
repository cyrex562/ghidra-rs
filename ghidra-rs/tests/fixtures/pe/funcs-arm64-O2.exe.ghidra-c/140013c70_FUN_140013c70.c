
undefined1  [16] FUN_140013c70(ulonglong param_1,ushort param_2)

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  ulonglong local_70;
  ushort local_68;
  ulonglong local_60;
  ushort local_58;
  ulonglong local_50;
  ulonglong uStack_48;
  
  uVar2 = (uint)param_2;
  uVar1 = uVar2 & 0x7fff;
  if (0x403d < uVar1) goto LAB_140013ed0;
  uVar2 = (uint)param_2;
  if ((((uVar2 ^ 0xffffffff) & 0x7fff) != 0) || (param_1 == 0x8000000000000000)) {
    if ((param_2 & 0x7fff) == 0 && param_1 == 0) goto LAB_140013ed0;
    if ((param_1 == 0) && (param_2 == 0)) {
      uVar2 = 0;
      param_1 = 0;
      goto LAB_140013ed0;
    }
  }
  local_70 = param_1;
  local_68 = param_2;
  if ((short)param_2 < 0) {
    local_60 = 0x8000000000000000;
    local_58 = 0xc03e;
    FUN_14001ae18(&local_50,&local_70,&local_60);
    local_60 = 0x8000000000000000;
    local_70 = local_50;
    local_68 = (ushort)uStack_48;
    local_58 = 0x403e;
    FUN_14001ae18(&local_50,&local_70,&local_60);
    local_58 = param_2 & 0x7fff;
  }
  else {
    local_60 = 0x8000000000000000;
    local_58 = 0x403e;
    FUN_14001ae18(&local_50,&local_70,&local_60);
    local_60 = 0x8000000000000000;
    local_70 = local_50;
    local_68 = (ushort)uStack_48;
    local_58 = 0xc03e;
    FUN_14001ae18(&local_50,&local_70,&local_60);
    local_58 = param_2 | 0x8000;
  }
  local_68 = (ushort)uStack_48;
  local_60 = param_1;
  FUN_14001ae18(&local_50,&local_70,&local_60);
  if (uVar1 < 0x3fff) {
    uVar2 = 0;
    if (0x7fffffff < (uint)(int)(short)param_2) {
      uVar2 = 0xbfff;
    }
    param_1 = 0;
    if (0x7fffffff < (uint)(int)(short)param_2) {
      param_1 = 0x8000000000000000;
    }
  }
  else {
    if (((((((ushort)uStack_48 ^ 0xffff) & 0x7fff) == 0) && (local_50 != 0x8000000000000000)) ||
        ((uStack_48 & 0x7fff) == 0 && local_50 == 0)) ||
       (((short)(ushort)uStack_48 < 0 || (local_50 == 0 && (uStack_48 & 0xffff) == 0)))) {
      local_60 = local_50;
      local_58 = (ushort)uStack_48;
      local_70 = param_1;
      local_68 = param_2;
    }
    else {
      local_60 = local_50;
      local_58 = (ushort)uStack_48;
      local_70 = param_1;
      local_68 = param_2;
      FUN_14001ae18(&local_50,&local_70,&local_60);
      local_60 = 0x8000000000000000;
      local_70 = local_50;
      local_68 = (ushort)uStack_48;
      local_58 = 0xbfff;
    }
    FUN_14001ae18(&local_50,&local_70,&local_60);
    uVar2 = (uint)(ushort)uStack_48;
    param_1 = local_50;
  }
LAB_140013ed0:
  auVar3._8_4_ = uVar2;
  auVar3._0_8_ = param_1;
  auVar3._12_4_ = 0;
  return auVar3;
}

