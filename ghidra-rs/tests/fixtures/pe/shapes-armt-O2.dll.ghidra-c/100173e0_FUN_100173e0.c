
void FUN_100173e0(uint *param_1,undefined4 param_2,uint param_3,uint param_4,ushort param_5)

{
  ushort uVar1;
  uint uVar2;
  bool bVar3;
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint uStack_34;
  ulonglong local_30;
  
  uVar2 = (uint)(short)param_5;
  uVar1 = param_5 & 0x7fff;
  if (0x403d < uVar1) goto LAB_100175ec;
  if (((~param_5 & 0x7fff) != 0) || (param_4 == 0x80000000 && param_3 == 0)) {
    if (((param_5 & 0x7fff) == 0 && param_3 == 0) && param_4 == 0) goto LAB_100175ec;
    bVar3 = param_3 == 0 && param_4 == 0;
    if (param_3 == 0 && param_4 == 0) {
      bVar3 = param_5 == 0;
    }
    if (bVar3) {
      param_5 = 0;
      param_3 = 0;
      param_4 = 0;
      goto LAB_100175ec;
    }
  }
  local_58 = param_3;
  local_54 = param_4;
  if ((int)uVar2 < 0) {
    local_48 = 0;
    local_40 = 0xc03e;
    local_50 = param_5;
    local_44 = 0x80000000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = uStack_34;
    local_50 = (ushort)local_30;
    local_48 = 0;
    local_44 = 0x80000000;
    local_40 = 0x403e;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = uStack_34;
    local_50 = (ushort)local_30;
    local_40 = uVar1;
  }
  else {
    local_48 = 0;
    local_40 = 0x403e;
    local_44 = 0x80000000;
    local_50 = param_5;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = uStack_34;
    local_48 = 0;
    local_50 = (ushort)local_30;
    local_40 = 0xc03e;
    local_44 = 0x80000000;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = uStack_34;
    local_50 = (ushort)local_30;
    local_40 = param_5 | 0x8000;
  }
  local_48 = param_3;
  local_44 = param_4;
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  if (uVar1 < 0x3fff) {
    param_3 = 0;
    param_4 = 0x80000000;
    param_5 = 0xbfff;
    if (uVar2 < 0x80000000) {
      param_4 = 0;
      param_5 = 0;
    }
    goto LAB_100175ec;
  }
  if ((((~(ushort)local_30 & 0x7fff) == 0) && (uStack_34 != -0x80000000 || local_38 != 0)) ||
     (((local_30 & 0x7fff) == 0 && local_38 == 0) && uStack_34 == 0)) {
LAB_100175ba:
    local_48 = local_38;
    local_44 = uStack_34;
    local_40 = (ushort)local_30;
    local_50 = param_5;
    local_58 = param_3;
    local_54 = param_4;
  }
  else {
    if (((short)(ushort)local_30 < 0) ||
       ((local_38 == 0 && uStack_34 == 0) && (ushort)local_30 == 0)) goto LAB_100175ba;
    local_48 = local_38;
    local_44 = uStack_34;
    local_40 = (ushort)local_30;
    local_50 = param_5;
    local_58 = param_3;
    local_54 = param_4;
    FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
    local_58 = local_38;
    local_54 = uStack_34;
    local_50 = (ushort)local_30;
    local_44 = -0x80000000;
    local_48 = 0;
    local_40 = 0xbfff;
  }
  FUN_1002068c((undefined8 *)&local_38,&local_58,&local_48);
  param_3 = local_38;
  param_4 = uStack_34;
  param_5 = (ushort)local_30;
LAB_100175ec:
  *param_1 = param_3;
  param_1[1] = param_4;
  *(ushort *)(param_1 + 2) = param_5;
  return;
}

