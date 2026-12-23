
int pragmaVtabFilter(long *param_1,undefined8 param_2,undefined8 param_3,uint param_4,long *param_5)

{
  int iVar1;
  int iVar2;
  usize uVar3;
  undefined8 uVar4;
  uint uVar5;
  long *plVar6;
  c_char *s;
  ulong uVar7;
  long lVar8;
  long lVar9;
  long *plVar10;
  undefined8 local_80;
  long local_78;
  uint local_70;
  int local_6c;
  uint local_68;
  undefined2 local_64;
  
  lVar9 = *param_1;
  plVar6 = param_1 + 1;
  uVar7 = (ulong)param_4;
  sqlite3_finalize(*plVar6);
  lVar8 = param_1[3];
  *plVar6 = 0;
  if (lVar8 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar8);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar8);
  }
  lVar8 = param_1[4];
  param_1[3] = 0;
  if (lVar8 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar8);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar8);
  }
  param_1[4] = 0;
  if (0 < (int)param_4) {
    plVar10 = param_1 + (ulong)((*(byte *)(*(long *)(lVar9 + 0x20) + 9) & 0x20) == 0) + 3;
    do {
      lVar8 = *param_5;
      if (lVar8 != 0) {
        if ((((*(ushort *)(lVar8 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar8 + 10) == '\x01'))
        {
          lVar8 = *(long *)(lVar8 + 0x10);
        }
        else {
          if ((*(ushort *)(lVar8 + 8) & 1) != 0) goto LAB_01082424;
          lVar8 = valueToText(lVar8,1);
        }
        if (lVar8 != 0) {
          lVar8 = sqlite3_mprintf("%s");
          *plVar10 = lVar8;
          if (lVar8 == 0) goto LAB_01082564;
        }
      }
LAB_01082424:
      uVar7 = uVar7 - 1;
      plVar10 = plVar10 + 1;
      param_5 = param_5 + 1;
    } while (uVar7 != 0);
  }
  local_80 = 0;
  local_78 = 0;
  local_6c = *(int *)(*(long *)(lVar9 + 0x18) + 0x8c);
  local_70 = 0;
  local_64 = 0;
  local_68 = 0;
  enlargeAndAppend(&local_80,"PRAGMA ",7);
  if (param_1[4] != 0) {
    sqlite3_str_appendf(&local_80,&DAT_010050df);
  }
  s = (c_char *)**(undefined8 **)(lVar9 + 0x20);
  if (s == (c_char *)0x0) {
    if (local_68 < local_70) goto LAB_0108251c;
    uVar5 = 0;
  }
  else {
    uVar3 = strlen(s);
    uVar7 = (ulong)local_68;
    uVar5 = (uint)uVar3 & 0x3fffffff;
    if (uVar5 + local_68 < local_70) {
      if ((uVar3 & 0x3fffffff) != 0) {
        local_68 = uVar5 + local_68;
        memcpyFast((____u8)(local_78 + uVar7),s,uVar3 & 0x3fffffff);
      }
      goto LAB_0108251c;
    }
  }
  enlargeAndAppend(&local_80,s,uVar5);
LAB_0108251c:
  if (param_1[3] != 0) {
    sqlite3_str_appendf(&local_80,"=%Q");
  }
  lVar8 = local_78;
  if (((local_78 != 0) && (*(undefined1 *)(local_78 + (ulong)local_68) = 0, local_6c != 0)) &&
     ((local_64._1_1_ >> 2 & 1) == 0)) {
    lVar8 = strAccumFinishRealloc(&local_80);
  }
  if (lVar8 == 0) {
LAB_01082564:
    iVar1 = 7;
  }
  else {
    iVar1 = sqlite3LockAndPrepare(*(undefined8 *)(lVar9 + 0x18),lVar8,0xffffffff,0x80,0,plVar6,0);
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(lVar8);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar8);
    if (iVar1 == 0) {
      iVar1 = pragmaVtabNext(param_1);
    }
    else {
      uVar4 = sqlite3_errmsg(*(undefined8 *)(lVar9 + 0x18));
      uVar4 = sqlite3_mprintf("%s",uVar4);
      *(undefined8 *)(lVar9 + 0x10) = uVar4;
    }
  }
  return iVar1;
}

