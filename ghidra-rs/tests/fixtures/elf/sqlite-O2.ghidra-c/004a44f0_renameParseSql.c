
undefined8 renameParseSql(long *param_1,undefined8 param_2,long param_3,long param_4,int param_5)

{
  undefined1 uVar1;
  undefined8 uVar2;
  long lVar3;
  long *plVar4;
  long in_FS_OFFSET;
  byte bVar5;
  long local_28;
  long local_20;
  
  bVar5 = 0;
  uVar1 = 1;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = 0;
  if (param_5 == 0) {
    uVar1 = sqlite3FindDbName(param_3);
  }
  *(undefined1 *)(param_3 + 0xc4) = uVar1;
  plVar4 = param_1;
  for (lVar3 = 0x32; lVar3 != 0; lVar3 = lVar3 + -1) {
    *plVar4 = 0;
    plVar4 = plVar4 + (ulong)bVar5 * -2 + 1;
  }
  *(undefined1 *)((long)param_1 + 0x10c) = 2;
  *param_1 = param_3;
  *(undefined4 *)(param_1 + 0x17) = 1;
  if (param_4 != 0) {
    uVar2 = sqlite3RunParser_constprop_0(param_1,param_4,&local_28);
    param_1[1] = local_28;
    if (*(char *)(param_3 + 99) == '\0') {
      if (((((int)uVar2 == 0) && (param_1[0x27] == 0)) && (param_1[0x28] == 0)) &&
         (param_1[0x29] == 0)) {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1aa4a,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        uVar2 = 0xb;
      }
      goto LAB_004a45c5;
    }
  }
  uVar2 = 7;
LAB_004a45c5:
  *(undefined1 *)(param_3 + 0xc4) = 0;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

