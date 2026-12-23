
void sqlite3ErrorMsg(long *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                    undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  long lVar5;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined1 *local_70;
  undefined1 **ppuStack_68;
  undefined8 *puStack_60;
  undefined8 uStack_58;
  
  ppuStack_68 = &local_70;
  puStack_60 = &local_a0;
  lVar5 = *param_1;
  uStack_58 = 0xffffff80ffffffd0;
  local_a0 = param_3;
  uStack_98 = param_4;
  local_90 = param_5;
  uStack_88 = param_6;
  local_80 = param_7;
  uStack_78 = param_8;
  local_70 = (undefined1 *)register0x00000008;
  puVar2 = (undefined8 *)sqlite3VMPrintf(lVar5,param_2,&local_70);
  if (*(char *)(lVar5 + 0x67) != '\0') {
    if (puVar2 == (undefined8 *)0x0) {
      return;
    }
    if (*(long *)(lVar5 + 0x2f8) != 0) {
      measureAllocationSize(lVar5,puVar2);
      return;
    }
    if (puVar2 < *(undefined8 **)(lVar5 + 0x1e8)) {
      if (*(undefined8 **)(lVar5 + 0x1d8) <= puVar2) {
        uVar4 = *(undefined8 *)(lVar5 + 0x1d0);
        *(undefined8 **)(lVar5 + 0x1d0) = puVar2;
        *puVar2 = uVar4;
        return;
      }
      if (*(undefined8 **)(lVar5 + 0x1e0) <= puVar2) {
        uVar4 = *(undefined8 *)(lVar5 + 0x1c0);
        *(undefined8 **)(lVar5 + 0x1c0) = puVar2;
        *puVar2 = uVar4;
        return;
      }
    }
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar2);
    return;
  }
  puVar3 = (undefined8 *)param_1[1];
  *(int *)(param_1 + 6) = (int)param_1[6] + 1;
  if (puVar3 == (undefined8 *)0x0) goto LAB_0103fec4;
  if (*(long *)(lVar5 + 0x2f8) != 0) {
    measureAllocationSize(lVar5);
    goto LAB_0103fec4;
  }
  if (puVar3 < *(undefined8 **)(lVar5 + 0x1e8)) {
    if (puVar3 < *(undefined8 **)(lVar5 + 0x1d8)) {
      if (puVar3 < *(undefined8 **)(lVar5 + 0x1e0)) goto LAB_0103fe34;
      uVar4 = *(undefined8 *)(lVar5 + 0x1c0);
      *(undefined8 **)(lVar5 + 0x1c0) = puVar3;
    }
    else {
      uVar4 = *(undefined8 *)(lVar5 + 0x1d0);
      *(undefined8 **)(lVar5 + 0x1d0) = puVar3;
    }
    *puVar3 = uVar4;
  }
  else {
LAB_0103fe34:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar3);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar3);
  }
LAB_0103fec4:
  param_1[1] = (long)puVar2;
  *(undefined4 *)(param_1 + 3) = 1;
  param_1[0x2f] = 0;
  return;
}

