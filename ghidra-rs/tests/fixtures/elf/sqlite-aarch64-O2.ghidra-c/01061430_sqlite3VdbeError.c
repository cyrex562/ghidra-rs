
void sqlite3VdbeError(long *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                     undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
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
  
  puVar4 = (undefined8 *)param_1[0x16];
  local_a0 = param_3;
  uStack_98 = param_4;
  local_90 = param_5;
  uStack_88 = param_6;
  local_80 = param_7;
  uStack_78 = param_8;
  if (puVar4 == (undefined8 *)0x0) goto LAB_01061504;
  lVar2 = *param_1;
  if (lVar2 != 0) {
    if (*(long *)(lVar2 + 0x2f8) != 0) {
      measureAllocationSize(lVar2,puVar4);
      goto LAB_01061504;
    }
    if (puVar4 < *(undefined8 **)(lVar2 + 0x1e8)) {
      if (*(undefined8 **)(lVar2 + 0x1d8) <= puVar4) {
        uVar3 = *(undefined8 *)(lVar2 + 0x1d0);
        *(undefined8 **)(lVar2 + 0x1d0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_01061504;
      }
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar4) {
        uVar3 = *(undefined8 *)(lVar2 + 0x1c0);
        *(undefined8 **)(lVar2 + 0x1c0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_01061504;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar4);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar4);
LAB_01061504:
  ppuStack_68 = &local_70;
  puStack_60 = &local_a0;
  uStack_58 = 0xffffff80ffffffd0;
  local_70 = (undefined1 *)register0x00000008;
  lVar2 = sqlite3VMPrintf(*param_1,param_2,&local_70);
  param_1[0x16] = lVar2;
  return;
}

