
ulong execSqlF(long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
              undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  int iVar1;
  undefined8 *puVar2;
  ulong uVar3;
  undefined8 uVar4;
  undefined1 auStack_a0 [8];
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined1 *local_70;
  undefined1 **ppuStack_68;
  undefined1 *puStack_60;
  undefined8 uStack_58;
  
  puStack_60 = auStack_a0;
  ppuStack_68 = &local_70;
  uStack_58 = 0xffffff80ffffffd8;
  local_98 = param_4;
  uStack_90 = param_5;
  local_88 = param_6;
  uStack_80 = param_7;
  local_78 = param_8;
  local_70 = (undefined1 *)register0x00000008;
  puVar2 = (undefined8 *)sqlite3VMPrintf(param_1,param_3,&local_70);
  if (puVar2 == (undefined8 *)0x0) {
    return 7;
  }
  uVar3 = execSql(param_1,param_2,puVar2);
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar2);
      return uVar3 & 0xffffffff;
    }
    if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar2) {
        uVar4 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar2;
        *puVar2 = uVar4;
        return uVar3;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar2) {
        uVar4 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar2;
        *puVar2 = uVar4;
        return uVar3;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar2);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar2);
  return uVar3 & 0xffffffff;
}

