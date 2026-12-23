
undefined8
sqlite3_create_function16
          (long param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,undefined8 param_5,
          undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  undefined8 uVar4;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 *local_80;
  undefined8 uStack_78;
  undefined8 local_70;
  long local_68;
  undefined8 uStack_60;
  
  uStack_78 = 0;
  local_80 = (undefined8 *)0x0;
  local_70 = 0;
  uStack_60 = 0;
  uStack_88 = 0;
  local_90 = 0;
  local_68 = param_1;
  sqlite3VdbeMemSetStr(&local_90,param_2,0xffffffffffffffff,2,0);
  if ((((ushort)uStack_88 >> 1 & 1) != 0) && (uStack_88._2_1_ != '\x01')) {
    sqlite3VdbeMemTranslate(&local_90,1);
  }
  puVar1 = local_80;
  if (*(char *)(param_1 + 99) == '\0') {
    iVar2 = sqlite3CreateFunc(param_1,local_80,param_3,param_4,param_5,param_6,param_7,param_8,0,0,0
                             );
    if (puVar1 != (undefined8 *)0x0) {
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) {
          if (*(undefined8 **)(param_1 + 0x1d8) <= puVar1) {
            uVar4 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar1;
            *puVar1 = uVar4;
            goto LAB_0104621c;
          }
          if (*(undefined8 **)(param_1 + 0x1e0) <= puVar1) {
            uVar4 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar1;
            *puVar1 = uVar4;
            goto LAB_0104621c;
          }
        }
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(puVar1);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar1);
      }
      else {
        measureAllocationSize(param_1,puVar1);
      }
    }
  }
  else {
    if ((uStack_88 & 0x2400) != 0 || (int)local_70 != 0) {
      vdbeMemClear(&local_90);
    }
    iVar2 = sqlite3CreateFunc(param_1,0,param_3,param_4,param_5,param_6,param_7,param_8,0,0,0);
  }
LAB_0104621c:
  if ((iVar2 == 0) && (*(char *)(param_1 + 99) == '\0')) {
    uVar4 = 0;
  }
  else {
    uVar4 = apiHandleError(param_1,iVar2);
  }
  return uVar4;
}

