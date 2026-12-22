
void sqlite3UniqueConstraint(long *param_1,undefined4 param_2,undefined8 *param_3)

{
  long *plVar1;
  char *__s;
  long lVar2;
  size_t sVar3;
  uint uVar4;
  undefined8 uVar5;
  char *__s_00;
  long in_FS_OFFSET;
  long local_68;
  long local_60;
  uint local_58;
  int local_54;
  uint local_50;
  ushort local_4c;
  long local_40;
  
  local_68 = *param_1;
  plVar1 = (long *)param_3[3];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_54 = *(int *)(local_68 + 0x88);
  local_60 = 0;
  local_58 = 0;
  local_50 = 0;
  local_4c = 0;
  if (param_3[10] == 0) {
    lVar2 = 0;
    if (*(short *)((long)param_3 + 0x5e) != 0) {
      do {
        __s = *(char **)((long)*(short *)(param_3[1] + lVar2 * 2) * 0x10 + plVar1[1]);
        if (lVar2 == 0) {
LAB_00424fcc:
          __s_00 = (char *)*plVar1;
          if (__s_00 == (char *)0x0) goto LAB_0042504e;
LAB_00424fd4:
          sVar3 = strlen(__s_00);
          uVar4 = (uint)sVar3 & 0x3fffffff;
        }
        else {
          uVar4 = local_50 + 2;
          if (local_58 <= uVar4) {
            enlargeAndAppend(&local_68,&DAT_004b717b,2);
            goto LAB_00424fcc;
          }
          *(undefined2 *)((ulong)local_50 + local_60) = 0x202c;
          __s_00 = (char *)*plVar1;
          local_50 = uVar4;
          if (__s_00 != (char *)0x0) goto LAB_00424fd4;
LAB_0042504e:
          uVar4 = 0;
        }
        sqlite3_str_append(&local_68,__s_00,uVar4);
        uVar4 = local_50 + 1;
        if (uVar4 < local_58) {
          *(undefined1 *)((ulong)local_50 + local_60) = 0x2e;
          local_50 = uVar4;
          if (__s == (char *)0x0) goto LAB_0042501d;
LAB_00424f85:
          sVar3 = strlen(__s);
          uVar4 = (uint)sVar3 & 0x3fffffff;
        }
        else {
          enlargeAndAppend(&local_68,&DAT_004b7fa9,1);
          if (__s != (char *)0x0) goto LAB_00424f85;
LAB_0042501d:
          uVar4 = 0;
        }
        lVar2 = lVar2 + 1;
        sqlite3_str_append(&local_68,__s,uVar4);
      } while ((int)lVar2 < (int)(uint)*(ushort *)((long)param_3 + 0x5e));
      goto LAB_00424ec3;
    }
  }
  else {
    sqlite3_str_appendf(&local_68,"index \'%q\'",*param_3);
LAB_00424ec3:
    if (local_60 != 0) {
      *(undefined1 *)(local_60 + (ulong)local_50) = 0;
      if ((local_54 == 0) || ((local_4c & 0x400) != 0)) {
        lVar2 = local_60;
      }
      else {
        lVar2 = strAccumFinishRealloc(&local_68);
      }
      goto LAB_00424ee6;
    }
  }
  lVar2 = 0;
LAB_00424ee6:
  uVar5 = 0x813;
  if ((*(byte *)((long)param_3 + 99) & 3) == 2) {
    uVar5 = 0x613;
  }
  sqlite3HaltConstraint(param_1,uVar5,param_2,lVar2,0xfffffff9,2);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

