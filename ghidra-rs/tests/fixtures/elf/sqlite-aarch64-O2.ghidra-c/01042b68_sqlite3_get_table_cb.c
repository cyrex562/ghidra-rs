
undefined8 sqlite3_get_table_cb(long *param_1,uint param_2,undefined8 *param_3,undefined8 *param_4)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  long lVar4;
  usize uVar5;
  ____u8 dest;
  ulong uVar6;
  ulong uVar7;
  
  iVar3 = *(int *)((long)param_1 + 0x14);
  uVar6 = (ulong)param_2;
  iVar2 = param_2 << (param_3 != (undefined8 *)0x0 && iVar3 == 0);
  if (*(uint *)(param_1 + 2) < (uint)(iVar2 + *(int *)((long)param_1 + 0x1c))) {
    uVar1 = iVar2 + *(uint *)(param_1 + 2) * 2;
    *(uint *)(param_1 + 2) = uVar1;
    lVar4 = sqlite3Realloc(*param_1,(ulong)uVar1 << 3);
    if (lVar4 == 0) {
LAB_01042d0c:
      *(undefined4 *)(param_1 + 4) = 7;
      return 1;
    }
    iVar3 = *(int *)((long)param_1 + 0x14);
    *param_1 = lVar4;
  }
  if (iVar3 == 0) {
    *(uint *)(param_1 + 3) = param_2;
    if (0 < (int)param_2) {
      uVar7 = (ulong)param_2;
      do {
        lVar4 = sqlite3_mprintf("%s",*param_4);
        if (lVar4 == 0) goto LAB_01042d0c;
        uVar1 = *(uint *)((long)param_1 + 0x1c);
        uVar7 = uVar7 - 1;
        *(long *)(*param_1 + (ulong)uVar1 * 8) = lVar4;
        *(uint *)((long)param_1 + 0x1c) = uVar1 + 1;
        param_4 = param_4 + 1;
      } while (uVar7 != 0);
    }
  }
  else if (*(uint *)(param_1 + 3) != param_2) {
    lVar4 = param_1[1];
    if (lVar4 != 0) {
      if (sqlite3Config != 0) {
        iVar3 = (*DAT_01118580)(lVar4);
        sqlite3Stat = sqlite3Stat - iVar3;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar4);
    }
    lVar4 = sqlite3_mprintf("sqlite3_get_table() called with two or more incompatible queries");
    param_1[1] = lVar4;
    *(undefined4 *)(param_1 + 4) = 1;
    return 1;
  }
  if (param_3 != (undefined8 *)0x0) {
    if (0 < (int)param_2) {
      do {
        if ((c_char *)*param_3 == (c_char *)0x0) {
          dest = (____u8)0x0;
        }
        else {
          uVar5 = strlen((c_char *)*param_3);
          iVar3 = sqlite3_initialize();
          if (iVar3 != 0) goto LAB_01042d0c;
          dest = (____u8)sqlite3Malloc((uVar5 & 0x3fffffff) + 1);
          if (dest == (____u8)0x0) goto LAB_01042d0c;
          memcpyFast(dest,(____const_u8)*param_3,(uVar5 & 0x3fffffff) + 1);
        }
        uVar1 = *(uint *)((long)param_1 + 0x1c);
        uVar6 = uVar6 - 1;
        param_3 = param_3 + 1;
        *(____u8 *)(*param_1 + (ulong)uVar1 * 8) = dest;
        *(uint *)((long)param_1 + 0x1c) = uVar1 + 1;
      } while (uVar6 != 0);
    }
    *(int *)((long)param_1 + 0x14) = *(int *)((long)param_1 + 0x14) + 1;
  }
  return 0;
}

