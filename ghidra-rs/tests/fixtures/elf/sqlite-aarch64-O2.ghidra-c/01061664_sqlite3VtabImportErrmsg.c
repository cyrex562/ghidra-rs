
void sqlite3VtabImportErrmsg(long *param_1,long param_2)

{
  int iVar1;
  usize uVar2;
  ____u8 dest;
  undefined8 uVar3;
  long lVar4;
  undefined8 *puVar5;
  c_char *s;
  
  if (*(long *)(param_2 + 0x10) == 0) {
    return;
  }
  puVar5 = (undefined8 *)param_1[0x16];
  lVar4 = *param_1;
  if (puVar5 == (undefined8 *)0x0) goto LAB_01061720;
  if (lVar4 != 0) {
    if (*(long *)(lVar4 + 0x2f8) != 0) {
      measureAllocationSize(lVar4,puVar5);
      goto LAB_01061720;
    }
    if (puVar5 < *(undefined8 **)(lVar4 + 0x1e8)) {
      if (*(undefined8 **)(lVar4 + 0x1d8) <= puVar5) {
        uVar3 = *(undefined8 *)(lVar4 + 0x1d0);
        *(undefined8 **)(lVar4 + 0x1d0) = puVar5;
        *puVar5 = uVar3;
        goto LAB_01061720;
      }
      if (*(undefined8 **)(lVar4 + 0x1e0) <= puVar5) {
        uVar3 = *(undefined8 *)(lVar4 + 0x1c0);
        *(undefined8 **)(lVar4 + 0x1c0) = puVar5;
        *puVar5 = uVar3;
        goto LAB_01061720;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar5);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar5);
LAB_01061720:
  s = *(c_char **)(param_2 + 0x10);
  if (s == (c_char *)0x0) {
    param_1[0x16] = 0;
  }
  else {
    uVar2 = strlen(s);
    if (lVar4 == 0) {
      dest = (____u8)sqlite3Malloc(uVar2 + 1);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(lVar4,uVar2 + 1);
    }
    if (dest != (____u8)0x0) {
      memcpyFast(dest,s,uVar2 + 1);
    }
    lVar4 = *(long *)(param_2 + 0x10);
    param_1[0x16] = (long)dest;
    if (lVar4 != 0) {
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(lVar4);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar4);
    }
  }
  *(undefined8 *)(param_2 + 0x10) = 0;
  return;
}

