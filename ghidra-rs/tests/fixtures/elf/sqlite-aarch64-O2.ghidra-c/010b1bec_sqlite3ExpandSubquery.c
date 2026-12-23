
undefined1 sqlite3ExpandSubquery(long *param_1,long param_2)

{
  undefined1 uVar1;
  undefined8 *puVar2;
  usize uVar3;
  ____u8 dest;
  c_char *s;
  long lVar4;
  long lVar5;
  
  lVar5 = *(long *)(param_2 + 0x28);
  if (*param_1 == 0) {
    puVar2 = (undefined8 *)sqlite3Malloc(0x68);
  }
  else {
    puVar2 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x68);
  }
  if (puVar2 == (undefined8 *)0x0) {
    *(undefined8 *)(param_2 + 0x20) = 0;
    uVar1 = 7;
  }
  else {
    puVar2[0xc] = 0;
    puVar2[1] = 0;
    *puVar2 = 0;
    puVar2[3] = 0;
    puVar2[2] = 0;
    puVar2[5] = 0;
    puVar2[4] = 0;
    puVar2[7] = 0;
    puVar2[6] = 0;
    puVar2[9] = 0;
    puVar2[8] = 0;
    puVar2[0xb] = 0;
    puVar2[10] = 0;
    s = *(c_char **)(param_2 + 0x18);
    lVar4 = *param_1;
    *(undefined8 **)(param_2 + 0x20) = puVar2;
    *(undefined4 *)((long)puVar2 + 0x2c) = 1;
    if (s == (c_char *)0x0) {
      dest = (____u8)sqlite3MPrintf(lVar4,"subquery_%u",*(undefined4 *)(lVar5 + 0x10));
    }
    else {
      uVar3 = strlen(s);
      if (lVar4 == 0) {
        dest = (____u8)sqlite3Malloc(uVar3 + 1);
      }
      else {
        dest = (____u8)sqlite3DbMallocRawNN(lVar4,uVar3 + 1);
      }
      if (dest != (____u8)0x0) {
        memcpyFast(dest,s,uVar3 + 1);
      }
    }
    *puVar2 = dest;
    do {
      lVar4 = lVar5;
      lVar5 = *(long *)(lVar4 + 0x50);
    } while (lVar5 != 0);
    sqlite3ColumnsFromExprList(param_1,*(undefined8 *)(lVar4 + 0x20),(long)puVar2 + 0x36,puVar2 + 1)
    ;
    lVar5 = param_1[6];
    *(undefined2 *)((long)puVar2 + 0x34) = 0xffff;
    uVar1 = (int)lVar5 != 0;
    *(undefined2 *)((long)puVar2 + 0x3a) = 200;
    *(uint *)(puVar2 + 6) = *(uint *)(puVar2 + 6) | 0x4200;
  }
  return uVar1;
}

