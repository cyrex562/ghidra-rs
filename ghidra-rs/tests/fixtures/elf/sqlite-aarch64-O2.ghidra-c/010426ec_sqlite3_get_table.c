
uint sqlite3_get_table(long param_1,undefined8 param_2,undefined8 *param_3,undefined4 *param_4,
                      undefined4 *param_5,long *param_6)

{
  int iVar1;
  uint uVar2;
  ulong *puVar3;
  ulong uVar4;
  long lVar5;
  ulong *puVar6;
  ulong *local_88;
  long local_80;
  undefined8 local_78;
  undefined8 uStack_70;
  uint local_68;
  
  *param_3 = 0;
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = 0;
  }
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0;
  }
  if (param_6 != (long *)0x0) {
    *param_6 = 0;
  }
  local_80 = 0;
  local_68 = 0;
  uStack_70 = 0x100000000;
  local_78 = 0x14;
  iVar1 = sqlite3_initialize();
  if ((iVar1 == 0) && (local_88 = (ulong *)sqlite3Malloc(0xa0), local_88 != (ulong *)0x0)) {
    *local_88 = 0;
    uVar2 = sqlite3_exec(param_1,param_2,sqlite3_get_table_cb,&local_88,param_6);
    lVar5 = local_80;
    puVar3 = local_88;
    *local_88 = (ulong)uStack_70._4_4_;
    if ((uVar2 & 0xff) == 4) {
      if (1 < (int)uStack_70._4_4_) {
        lVar5 = (ulong)uStack_70._4_4_ - 1;
        puVar6 = local_88;
        do {
          puVar6 = puVar6 + 1;
          uVar4 = *puVar6;
          if (uVar4 != 0) {
            if (sqlite3Config != 0) {
              iVar1 = (*DAT_01118580)(uVar4);
              sqlite3Stat = sqlite3Stat - iVar1;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(uVar4);
          }
          lVar5 = lVar5 + -1;
        } while (lVar5 != 0);
      }
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
      if (local_80 != 0) {
        if (param_6 != (long *)0x0) {
          lVar5 = *param_6;
          if (lVar5 != 0) {
            if (sqlite3Config != 0) {
              iVar1 = (*DAT_01118580)(lVar5);
              sqlite3Stat = sqlite3Stat - iVar1;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(lVar5);
          }
          lVar5 = sqlite3_mprintf("%s",local_80);
          *param_6 = lVar5;
          if (local_80 == 0) goto LAB_01042760;
        }
        lVar5 = local_80;
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(local_80);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar5);
      }
      goto LAB_01042760;
    }
    if (local_80 != 0) {
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(local_80);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar5);
    }
    puVar3 = local_88;
    if (uVar2 != 0) {
      if (1 < (int)*local_88) {
        lVar5 = (*local_88 & 0x7fffffff) - 1;
        puVar6 = local_88;
        do {
          puVar6 = puVar6 + 1;
          uVar4 = *puVar6;
          if (uVar4 != 0) {
            if (sqlite3Config != 0) {
              iVar1 = (*DAT_01118580)(uVar4);
              sqlite3Stat = sqlite3Stat - iVar1;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(uVar4);
          }
          lVar5 = lVar5 + -1;
        } while (lVar5 != 0);
      }
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
      return uVar2;
    }
    if ((uint)local_78 <= uStack_70._4_4_) {
LAB_01042a80:
      *param_3 = puVar3 + 1;
      if (param_5 != (undefined4 *)0x0) {
        *param_5 = (undefined4)uStack_70;
      }
      if (param_4 == (undefined4 *)0x0) {
        return 0;
      }
      *param_4 = local_78._4_4_;
      return 0;
    }
    puVar3 = (ulong *)sqlite3Realloc(local_88,(ulong)uStack_70._4_4_ << 3);
    puVar6 = local_88;
    if (puVar3 != (ulong *)0x0) goto LAB_01042a80;
    if (1 < (int)*local_88) {
      lVar5 = (*local_88 & 0x7fffffff) - 1;
      puVar3 = local_88;
      do {
        puVar3 = puVar3 + 1;
        uVar4 = *puVar3;
        if (uVar4 != 0) {
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(uVar4);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(uVar4);
        }
        lVar5 = lVar5 + -1;
      } while (lVar5 != 0);
    }
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar6);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar6);
  }
  local_68 = 7;
LAB_01042760:
  *(uint *)(param_1 + 0x50) = local_68;
  return local_68;
}

