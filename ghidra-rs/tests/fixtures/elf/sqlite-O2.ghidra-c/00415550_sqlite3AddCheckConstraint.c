
void sqlite3AddCheckConstraint(long *param_1,long param_2,long param_3,long param_4)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  long in_FS_OFFSET;
  long local_28;
  int local_20;
  long local_10;
  
  lVar2 = param_1[0x27];
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = *param_1;
  if (((lVar2 == 0) || (*(char *)((long)param_1 + 0x10c) == '\x01')) ||
     ((*(byte *)(*(long *)(*(long *)((ulong)*(byte *)(lVar3 + 0xc4) * 0x20 + *(long *)(lVar3 + 0x20)
                                    + 8) + 8) + 0x28) & 1) != 0)) {
    if (param_2 != 0) {
      if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ExprDeleteNN(lVar3);
        return;
      }
      goto LAB_004156d3;
    }
  }
  else {
    lVar3 = sqlite3ExprListAppend(param_1,*(undefined8 *)(lVar2 + 0x20),param_2);
    *(long *)(lVar2 + 0x20) = lVar3;
    if ((int)param_1[0xd] == 0) {
      bVar1 = sqlite3CtypeMap[*(byte *)(param_3 + 1)];
      while (local_28 = param_3 + 1, (bVar1 & 1) != 0) {
        bVar1 = sqlite3CtypeMap[*(byte *)(param_3 + 2)];
        param_3 = local_28;
      }
      while ((sqlite3CtypeMap[*(byte *)(param_4 + -1)] & 1) != 0) {
        param_4 = param_4 + -1;
      }
      local_20 = (int)param_4 - (int)local_28;
      if (lVar3 != 0) {
        sqlite3ExprListSetName_part_0(param_1,lVar3,&local_28,1);
      }
    }
    else if (lVar3 != 0) {
      if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ExprListSetName_part_0(param_1,lVar3,param_1 + 0xc,1);
        return;
      }
      goto LAB_004156d3;
    }
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004156d3:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

