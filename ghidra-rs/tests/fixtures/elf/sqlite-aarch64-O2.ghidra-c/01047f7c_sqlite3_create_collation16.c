
undefined8
sqlite3_create_collation16
          (long param_1,undefined8 param_2,undefined4 param_3,undefined8 param_4,undefined8 param_5)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined8 *local_70;
  undefined8 uStack_68;
  undefined8 local_60;
  long local_58;
  undefined8 uStack_50;
  
  uStack_68 = 0;
  local_70 = (undefined8 *)0x0;
  local_60 = 0;
  uStack_50 = 0;
  uStack_78 = 0;
  local_80 = 0;
  local_58 = param_1;
  sqlite3VdbeMemSetStr(&local_80,param_2,0xffffffffffffffff,2,0);
  if ((((ushort)uStack_78 >> 1 & 1) != 0) && (uStack_78._2_1_ != '\x01')) {
    sqlite3VdbeMemTranslate(&local_80,1);
  }
  puVar1 = local_70;
  if (*(char *)(param_1 + 99) == '\0') {
    if (local_70 != (undefined8 *)0x0) {
      iVar2 = createCollation(param_1,local_70,param_3,param_4,param_5,0);
      if (*(long *)(param_1 + 0x2f8) != 0) {
        measureAllocationSize(param_1,puVar1);
        goto LAB_01048058;
      }
      if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) {
        if (*(undefined8 **)(param_1 + 0x1d8) <= puVar1) {
          uVar4 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar1;
          *puVar1 = uVar4;
          goto LAB_01048058;
        }
        if (*(undefined8 **)(param_1 + 0x1e0) <= puVar1) {
          uVar4 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar1;
          *puVar1 = uVar4;
          goto LAB_01048058;
        }
      }
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(puVar1);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar1);
      goto LAB_01048058;
    }
  }
  else if ((uStack_78 & 0x2400) != 0 || (int)local_60 != 0) {
    vdbeMemClear(&local_80);
  }
  iVar2 = 0;
LAB_01048058:
  if ((iVar2 == 0) && (*(char *)(param_1 + 99) == '\0')) {
    uVar4 = 0;
  }
  else {
    uVar4 = apiHandleError(param_1,iVar2);
  }
  return uVar4;
}

