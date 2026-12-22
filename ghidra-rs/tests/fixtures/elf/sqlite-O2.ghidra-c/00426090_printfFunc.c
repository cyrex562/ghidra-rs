
void printfFunc(long *param_1,int param_2,long *param_3)

{
  long lVar1;
  uint uVar2;
  long lVar3;
  long in_FS_OFFSET;
  int local_48 [2];
  long *local_40;
  long local_38;
  long local_30;
  undefined4 local_28;
  int local_24;
  uint local_20;
  ushort local_1c;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if ((0 < param_2) && (lVar3 = *param_3, lVar3 != 0)) {
    lVar1 = *(long *)(*param_1 + 0x28);
    if (((~*(ushort *)(lVar3 + 8) & 0x202) == 0) && (*(char *)(lVar3 + 10) == '\x01')) {
      lVar3 = *(long *)(lVar3 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar3 + 8) & 1) != 0) goto LAB_004260ad;
      lVar3 = valueToText(lVar3,1);
    }
    if (lVar3 != 0) {
      local_40 = param_3 + 1;
      local_48[0] = param_2 + -1;
      local_24 = *(int *)(lVar1 + 0x88);
      local_1c = 0x200;
      local_48[1] = 0;
      local_30 = 0;
      local_28 = 0;
      local_20 = 0;
      local_38 = lVar1;
      sqlite3_str_appendf(&local_38,lVar3,local_48);
      uVar2 = local_20;
      lVar3 = local_30;
      if (((local_30 != 0) && (*(undefined1 *)(local_30 + (ulong)local_20) = 0, local_24 != 0)) &&
         ((local_1c & 0x400) == 0)) {
        lVar3 = strAccumFinishRealloc(&local_38);
      }
      setResultStrOrError(param_1,lVar3,uVar2,1,sqlite3OomFault);
    }
  }
LAB_004260ad:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

