
void sqlite3NestedParse(long *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                       undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  int iVar3;
  undefined8 *puVar4;
  long lVar5;
  undefined8 local_130;
  undefined8 uStack_128;
  undefined8 local_120;
  undefined8 uStack_118;
  undefined8 local_110;
  undefined8 uStack_108;
  undefined1 *local_100;
  undefined1 **ppuStack_f8;
  undefined8 *puStack_f0;
  long lStack_e8;
  long local_e0;
  long lStack_d8;
  long lStack_d0;
  long lStack_c8;
  long local_c0;
  long lStack_b8;
  long lStack_b0;
  long lStack_a8;
  long local_a0;
  long lStack_98;
  long lStack_90;
  long lStack_88;
  long local_80;
  long lStack_78;
  long local_70;
  undefined8 *local_68;
  
  local_68 = (undefined8 *)0x0;
  if ((int)param_1[6] != 0) {
    return;
  }
  puStack_f0 = &local_130;
  lVar5 = *param_1;
  ppuStack_f8 = &local_100;
  uVar1 = *(undefined4 *)(lVar5 + 0x2c);
  lStack_e8 = 0xffffff80ffffffd0;
  local_130 = param_3;
  uStack_128 = param_4;
  local_120 = param_5;
  uStack_118 = param_6;
  local_110 = param_7;
  uStack_108 = param_8;
  local_100 = (undefined1 *)register0x00000008;
  puVar4 = (undefined8 *)sqlite3VMPrintf(lVar5,param_2,&local_100);
  if (puVar4 == (undefined8 *)0x0) {
    if (*(char *)(lVar5 + 99) == '\0') {
      *(undefined4 *)(param_1 + 3) = 0x12;
    }
    *(int *)(param_1 + 6) = (int)param_1[6] + 1;
    return;
  }
  lStack_98 = param_1[0x2c];
  local_a0 = param_1[0x2b];
  lStack_88 = param_1[0x2e];
  lStack_90 = param_1[0x2d];
  lStack_78 = param_1[0x30];
  local_80 = param_1[0x2f];
  lStack_b8 = param_1[0x28];
  local_c0 = param_1[0x27];
  lStack_a8 = param_1[0x2a];
  lStack_b0 = param_1[0x29];
  lStack_e8 = param_1[0x22];
  puStack_f0 = (undefined8 *)param_1[0x21];
  lStack_d8 = param_1[0x24];
  local_e0 = param_1[0x23];
  lStack_c8 = param_1[0x26];
  lStack_d0 = param_1[0x25];
  *(char *)((long)param_1 + 0x1e) = *(char *)((long)param_1 + 0x1e) + '\x01';
  local_70 = param_1[0x31];
  param_1[0x31] = 0;
  ppuStack_f8 = (undefined1 **)param_1[0x20];
  local_100 = (undefined1 *)param_1[0x1f];
  param_1[0x22] = 0;
  param_1[0x21] = 0;
  param_1[0x24] = 0;
  param_1[0x23] = 0;
  param_1[0x26] = 0;
  param_1[0x25] = 0;
  param_1[0x28] = 0;
  param_1[0x27] = 0;
  param_1[0x2a] = 0;
  param_1[0x29] = 0;
  param_1[0x2c] = 0;
  param_1[0x2b] = 0;
  param_1[0x2e] = 0;
  param_1[0x2d] = 0;
  param_1[0x30] = 0;
  param_1[0x2f] = 0;
  param_1[0x20] = 0;
  param_1[0x1f] = 0;
  *(uint *)(lVar5 + 0x2c) = *(uint *)(lVar5 + 0x2c) | 2;
  sqlite3RunParser(param_1,puVar4,&local_68);
  puVar2 = local_68;
  *(undefined4 *)(lVar5 + 0x2c) = uVar1;
  if (local_68 != (undefined8 *)0x0) {
    if (*(long *)(lVar5 + 0x2f8) == 0) {
      if (local_68 < *(undefined8 **)(lVar5 + 0x1e8)) {
        if (local_68 < *(undefined8 **)(lVar5 + 0x1d8)) {
          if (local_68 < *(undefined8 **)(lVar5 + 0x1e0)) goto LAB_010ac564;
          *local_68 = *(undefined8 *)(lVar5 + 0x1c0);
          *(undefined8 **)(lVar5 + 0x1c0) = local_68;
        }
        else {
          *local_68 = *(undefined8 *)(lVar5 + 0x1d0);
          *(undefined8 **)(lVar5 + 0x1d0) = local_68;
        }
      }
      else {
LAB_010ac564:
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(local_68);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar2);
      }
    }
    else {
      measureAllocationSize(lVar5);
    }
  }
  if (*(long *)(lVar5 + 0x2f8) != 0) {
    measureAllocationSize(lVar5,puVar4);
    goto LAB_010ac680;
  }
  if (puVar4 < *(undefined8 **)(lVar5 + 0x1e8)) {
    if (*(undefined8 **)(lVar5 + 0x1d8) <= puVar4) {
      *puVar4 = *(undefined8 *)(lVar5 + 0x1d0);
      *(undefined8 **)(lVar5 + 0x1d0) = puVar4;
      goto LAB_010ac680;
    }
    if (*(undefined8 **)(lVar5 + 0x1e0) <= puVar4) {
      *puVar4 = *(undefined8 *)(lVar5 + 0x1c0);
      *(undefined8 **)(lVar5 + 0x1c0) = puVar4;
      goto LAB_010ac680;
    }
  }
  if (sqlite3Config != 0) {
    iVar3 = (*DAT_01118580)(puVar4);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar4);
LAB_010ac680:
  param_1[0x30] = lStack_78;
  param_1[0x2f] = local_80;
  param_1[0x2c] = lStack_98;
  param_1[0x2b] = local_a0;
  param_1[0x2e] = lStack_88;
  param_1[0x2d] = lStack_90;
  param_1[0x31] = local_70;
  *(char *)((long)param_1 + 0x1e) = *(char *)((long)param_1 + 0x1e) + -1;
  param_1[0x24] = lStack_d8;
  param_1[0x23] = local_e0;
  param_1[0x26] = lStack_c8;
  param_1[0x25] = lStack_d0;
  param_1[0x28] = lStack_b8;
  param_1[0x27] = local_c0;
  param_1[0x2a] = lStack_a8;
  param_1[0x29] = lStack_b0;
  param_1[0x20] = (long)ppuStack_f8;
  param_1[0x1f] = (long)local_100;
  param_1[0x22] = lStack_e8;
  param_1[0x21] = (long)puStack_f0;
  return;
}

