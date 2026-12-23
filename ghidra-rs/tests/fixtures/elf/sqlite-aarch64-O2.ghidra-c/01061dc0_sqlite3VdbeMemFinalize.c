
undefined4 sqlite3VdbeMemFinalize(undefined8 *param_1,long param_2)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined1 *local_58;
  long local_50;
  undefined8 *puStack_48;
  undefined8 local_40;
  undefined8 uStack_38;
  undefined8 uStack_30;
  undefined8 uStack_28;
  
  local_58 = (undefined1 *)&local_90;
  local_90 = 0;
  uStack_78 = 0;
  uStack_80 = 0;
  uStack_88 = 1;
  uStack_68 = param_1[5];
  local_70 = 0;
  local_60 = 0;
  uStack_38 = 0;
  local_40 = 0;
  uStack_28 = 0;
  uStack_30 = 0;
  local_50 = param_2;
  puStack_48 = param_1;
  (**(code **)(param_2 + 0x20))(&local_58);
  if (*(int *)(param_1 + 4) < 1) goto LAB_01061eac;
  lVar2 = param_1[5];
  puVar4 = (undefined8 *)param_1[3];
  if (lVar2 != 0) {
    if (*(long *)(lVar2 + 0x2f8) != 0) {
      measureAllocationSize(lVar2,puVar4);
      goto LAB_01061eac;
    }
    if (puVar4 < *(undefined8 **)(lVar2 + 0x1e8)) {
      if (*(undefined8 **)(lVar2 + 0x1d8) <= puVar4) {
        uVar3 = *(undefined8 *)(lVar2 + 0x1d0);
        *(undefined8 **)(lVar2 + 0x1d0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_01061eac;
      }
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar4) {
        uVar3 = *(undefined8 *)(lVar2 + 0x1c0);
        *(undefined8 **)(lVar2 + 0x1c0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_01061eac;
      }
    }
  }
  if (puVar4 != (undefined8 *)0x0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar4);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar4);
  }
LAB_01061eac:
  param_1[5] = uStack_68;
  param_1[4] = local_70;
  param_1[1] = uStack_88;
  *param_1 = local_90;
  param_1[3] = uStack_78;
  param_1[2] = uStack_80;
  param_1[6] = local_60;
  return uStack_38._4_4_;
}

