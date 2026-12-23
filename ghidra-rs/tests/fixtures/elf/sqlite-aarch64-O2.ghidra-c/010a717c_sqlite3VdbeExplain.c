
void sqlite3VdbeExplain(undefined8 *param_1,char param_2,undefined8 param_3,undefined8 param_4,
                       undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  undefined4 uVar1;
  undefined8 uVar2;
  undefined1 auStack_a0 [8];
  undefined8 local_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 uStack_78;
  undefined1 *local_70;
  undefined1 **ppuStack_68;
  undefined1 *puStack_60;
  undefined8 uStack_58;
  
  if (*(char *)((long)param_1 + 0x10b) == '\x02') {
    ppuStack_68 = &local_70;
    puStack_60 = auStack_a0;
    uStack_58 = 0xffffff80ffffffd8;
    local_98 = param_4;
    local_90 = param_5;
    uStack_88 = param_6;
    local_80 = param_7;
    uStack_78 = param_8;
    local_70 = (undefined1 *)register0x00000008;
    uVar2 = sqlite3VMPrintf(*param_1,param_3,&local_70);
    uVar1 = *(undefined4 *)(param_1[2] + 0x98);
    sqlite3VdbeAddOp4(param_1[2],0xb4,uVar1,*(undefined4 *)(param_1 + 0x23),0,uVar2,0xfffffff9);
    if (param_2 != '\0') {
      *(undefined4 *)(param_1 + 0x23) = uVar1;
    }
  }
  return;
}

