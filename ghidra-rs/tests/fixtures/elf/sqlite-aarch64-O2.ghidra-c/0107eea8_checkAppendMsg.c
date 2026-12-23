
void checkAppendMsg(long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                   undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  uint uVar1;
  long lVar2;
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
  
  if (*(int *)(param_1 + 0x1c) == 0) {
    return;
  }
  *(int *)(param_1 + 0x1c) = *(int *)(param_1 + 0x1c) + -1;
  *(int *)(param_1 + 0x20) = *(int *)(param_1 + 0x20) + 1;
  uVar1 = *(uint *)(param_1 + 0x50);
  local_a0 = param_3;
  uStack_98 = param_4;
  local_90 = param_5;
  uStack_88 = param_6;
  local_80 = param_7;
  uStack_78 = param_8;
  if (uVar1 != 0) {
    if (*(uint *)(param_1 + 0x48) <= uVar1 + 1) {
      enlargeAndAppend(param_1 + 0x38,"\n",1);
      lVar2 = *(long *)(param_1 + 0x28);
      goto joined_r0x0107ef44;
    }
    *(uint *)(param_1 + 0x50) = uVar1 + 1;
    *(undefined1 *)(*(long *)(param_1 + 0x40) + (ulong)uVar1) = 10;
  }
  lVar2 = *(long *)(param_1 + 0x28);
joined_r0x0107ef44:
  if (lVar2 != 0) {
    sqlite3_str_appendf(param_1 + 0x38,lVar2,*(undefined4 *)(param_1 + 0x30),
                        *(undefined4 *)(param_1 + 0x34));
  }
  uStack_58 = 0xffffff80ffffffd0;
  local_70 = (undefined1 *)register0x00000008;
  ppuStack_68 = &local_70;
  puStack_60 = &local_a0;
  sqlite3_str_vappendf(param_1 + 0x38,param_2,&local_70);
  if (*(char *)(param_1 + 0x54) == '\a') {
    *(undefined4 *)(param_1 + 0x24) = 1;
  }
  return;
}

