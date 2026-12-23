
void FUN_140082750(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined4 uVar1;
  longlong lVar2;
  undefined8 *puVar3;
  int iVar4;
  byte *pbVar5;
  undefined8 local_res18;
  undefined8 local_res20;
  undefined8 local_d8 [19];
  undefined8 *local_40;
  undefined8 *local_38;
  
  local_38 = (undefined8 *)0x0;
  if ((int)param_1[6] != 0) {
    return;
  }
  lVar2 = *param_1;
  uVar1 = *(undefined4 *)(lVar2 + 0x2c);
  local_40 = &local_res18;
  local_res18 = param_3;
  local_res20 = param_4;
  pbVar5 = (byte *)FUN_140020970(lVar2);
  if (pbVar5 == (byte *)0x0) {
    if (*(char *)(lVar2 + 99) == '\0') {
      *(undefined4 *)(param_1 + 3) = 0x12;
    }
    *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    return;
  }
  *(char *)((longlong)param_1 + 0x1e) = *(char *)((longlong)param_1 + 0x1e) + '\x01';
  FUN_1400d2d90(local_d8,param_1 + 0x1f,0x98);
  param_1[0x1f] = 0;
  param_1[0x20] = 0;
  param_1[0x21] = 0;
  param_1[0x22] = 0;
  param_1[0x23] = 0;
  param_1[0x24] = 0;
  param_1[0x25] = 0;
  param_1[0x26] = 0;
  param_1[0x27] = 0;
  param_1[0x28] = 0;
  param_1[0x29] = 0;
  param_1[0x2a] = 0;
  param_1[0x2b] = 0;
  param_1[0x2c] = 0;
  param_1[0x2d] = 0;
  param_1[0x2e] = 0;
  param_1[0x2f] = 0;
  param_1[0x30] = 0;
  param_1[0x31] = 0;
  *(byte *)(lVar2 + 0x2c) = *(byte *)(lVar2 + 0x2c) | 2;
  FUN_140015100((undefined **)param_1,pbVar5,(double *)&local_38);
  puVar3 = local_38;
  *(undefined4 *)(lVar2 + 0x2c) = uVar1;
  if (local_38 != (undefined8 *)0x0) {
    if (*(longlong *)(lVar2 + 0x300) == 0) {
      if (local_38 < *(undefined8 **)(lVar2 + 0x1f0)) {
        if (local_38 < *(undefined8 **)(lVar2 + 0x1e0)) {
          if (local_38 < *(undefined8 **)(lVar2 + 0x1e8)) goto LAB_140082888;
          *local_38 = *(undefined8 *)(lVar2 + 0x1c8);
          *(undefined8 **)(lVar2 + 0x1c8) = local_38;
        }
        else {
          *local_38 = *(undefined8 *)(lVar2 + 0x1d8);
          *(undefined8 **)(lVar2 + 0x1d8) = local_38;
        }
      }
      else {
LAB_140082888:
        if (DAT_14011ca28 != 0) {
          iVar4 = (*DAT_14011ca60)(local_38);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar3);
      }
    }
    else {
      FUN_14001cf80(lVar2,(ulonglong)local_38);
    }
  }
  if (*(longlong *)(lVar2 + 0x300) != 0) {
    FUN_14001cf80(lVar2,(ulonglong)pbVar5);
    goto LAB_140082964;
  }
  if (pbVar5 < *(byte **)(lVar2 + 0x1f0)) {
    if (*(byte **)(lVar2 + 0x1e0) <= pbVar5) {
      *(undefined8 *)pbVar5 = *(undefined8 *)(lVar2 + 0x1d8);
      *(byte **)(lVar2 + 0x1d8) = pbVar5;
      goto LAB_140082964;
    }
    if (*(byte **)(lVar2 + 0x1e8) <= pbVar5) {
      *(undefined8 *)pbVar5 = *(undefined8 *)(lVar2 + 0x1c8);
      *(byte **)(lVar2 + 0x1c8) = pbVar5;
      goto LAB_140082964;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(pbVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(pbVar5);
LAB_140082964:
  FUN_1400d2d90(param_1 + 0x1f,local_d8,0x98);
  *(char *)((longlong)param_1 + 0x1e) = *(char *)((longlong)param_1 + 0x1e) + -1;
  return;
}

