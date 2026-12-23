
undefined4 FUN_140032c70(undefined8 *param_1,longlong param_2)

{
  undefined8 *puVar1;
  longlong lVar2;
  int iVar3;
  undefined8 *local_90;
  longlong local_88;
  undefined8 *local_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 uStack_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 local_28;
  
  local_78 = 0;
  uStack_70 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_58 = 0;
  local_48 = 0;
  uStack_40 = 0;
  local_38 = 0;
  local_28 = 0;
  uStack_50 = 1;
  uStack_30 = param_1[5];
  local_90 = &local_58;
  local_88 = param_2;
  local_80 = param_1;
  (**(code **)(param_2 + 0x20))(&local_90);
  if (*(int *)(param_1 + 4) < 1) goto LAB_140032d3c;
  puVar1 = (undefined8 *)param_1[3];
  lVar2 = param_1[5];
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar1);
      goto LAB_140032d3c;
    }
    if (puVar1 < *(undefined8 **)(lVar2 + 0x1f0)) {
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar1) {
        *puVar1 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined8 **)(lVar2 + 0x1d8) = puVar1;
        goto LAB_140032d3c;
      }
      if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar1) {
        *puVar1 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined8 **)(lVar2 + 0x1c8) = puVar1;
        goto LAB_140032d3c;
      }
    }
  }
  if (puVar1 != (undefined8 *)0x0) {
    if (DAT_14011ca28 != 0) {
      iVar3 = (*DAT_14011ca60)(puVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(puVar1);
  }
LAB_140032d3c:
  param_1[6] = local_28;
  param_1[4] = local_38;
  param_1[5] = uStack_30;
  param_1[2] = local_48;
  param_1[3] = uStack_40;
  *param_1 = local_58;
  param_1[1] = uStack_50;
  return uStack_70._4_4_;
}

