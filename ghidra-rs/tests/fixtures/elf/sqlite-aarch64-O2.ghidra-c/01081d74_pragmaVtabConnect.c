
int pragmaVtabConnect(undefined8 param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4,
                     undefined8 *param_5,undefined8 *param_6)

{
  uint uVar1;
  byte bVar2;
  int iVar3;
  undefined8 uVar4;
  ulong uVar5;
  undefined8 *puVar6;
  char cVar7;
  char cVar8;
  long lVar9;
  undefined6 local_138;
  undefined2 uStack_132;
  undefined6 uStack_130;
  undefined8 local_70;
  undefined6 *local_68;
  uint local_60;
  int local_5c;
  uint uStack_58;
  undefined2 local_54;
  
  local_60 = 200;
  local_68 = &local_138;
  local_5c = 0;
  uStack_58 = 0xe;
  local_70 = 0;
  local_138 = 0x455441455243;
  local_54 = 0;
  uStack_132 = 0x5420;
  uStack_130 = 0x7820454c4241;
  if (*(char *)((long)param_2 + 0xb) == '\0') {
    sqlite3_str_appendf(&local_70,"(\"%s\"",*param_2);
LAB_01081e5c:
    lVar9 = 1;
  }
  else {
    bVar2 = *(byte *)((long)param_2 + 10);
    sqlite3_str_appendf(&local_70,"%c\"%s\"",0x28,(&pragCName)[bVar2]);
    if (*(byte *)((long)param_2 + 0xb) < 2) goto LAB_01081e5c;
    lVar9 = 1;
    do {
      sqlite3_str_appendf(&local_70,"%c\"%s\"",0x2c,(&pragCName)[(ulong)bVar2 + lVar9]);
      lVar9 = lVar9 + 1;
    } while ((uint)lVar9 < (uint)*(byte *)((long)param_2 + 0xb));
  }
  bVar2 = *(byte *)((long)param_2 + 9);
  uVar5 = (ulong)uStack_58;
  if ((bVar2 >> 5 & 1) == 0) {
    cVar8 = '\0';
    cVar7 = '\0';
  }
  else {
    if (uStack_58 + 0xb < local_60) {
      builtin_strncpy((char *)((long)local_68 + uVar5),",arg HIDDEN",0xb);
      uStack_58 = uStack_58 + 0xb;
    }
    else {
      enlargeAndAppend(&local_70,",arg HIDDEN",0xb);
    }
    bVar2 = *(byte *)((long)param_2 + 9);
    uVar5 = (ulong)uStack_58;
    cVar8 = '\x01';
    cVar7 = '\x01';
  }
  if (0x3f < bVar2) {
    uVar1 = (int)uVar5 + 0xe;
    if (uVar1 < local_60) {
      builtin_strncpy((char *)((long)local_68 + uVar5),",schema HIDDEN",0xe);
      uStack_58 = uVar1;
    }
    else {
      enlargeAndAppend(&local_70,",schema HIDDEN",0xe);
    }
    uVar5 = (ulong)uStack_58;
    cVar7 = cVar8 + '\x01';
  }
  uVar1 = (int)uVar5 + 1;
  if (uVar1 < local_60) {
    *(undefined1 *)((long)local_68 + uVar5) = 0x29;
    uStack_58 = uVar1;
  }
  else {
    enlargeAndAppend(&local_70,&DAT_01005733,1);
  }
  if (((local_68 != (undefined6 *)0x0) &&
      (*(undefined1 *)((long)local_68 + (ulong)uStack_58) = 0, local_5c != 0)) &&
     (((byte)((ushort)local_54 >> 10) & 1) == 0)) {
    strAccumFinishRealloc(&local_70);
  }
  iVar3 = sqlite3_declare_vtab(param_1,&local_138);
  if (iVar3 == 0) {
    iVar3 = sqlite3_initialize();
    if (iVar3 == 0) {
      puVar6 = (undefined8 *)sqlite3Malloc(0x30);
      if (puVar6 != (undefined8 *)0x0) {
        iVar3 = 0;
        puVar6[3] = 0;
        puVar6[2] = 0;
        puVar6[5] = 0;
        puVar6[4] = 0;
        puVar6[1] = 0;
        *puVar6 = 0;
        puVar6[3] = param_1;
        puVar6[4] = param_2;
        *(char *)((long)puVar6 + 0x29) = (char)lVar9;
        *(char *)(puVar6 + 5) = cVar7;
        goto LAB_0108201c;
      }
    }
    else {
      puVar6 = (undefined8 *)0x0;
    }
    iVar3 = 7;
  }
  else {
    uVar4 = sqlite3_errmsg(param_1);
    uVar4 = sqlite3_mprintf("%s",uVar4);
    puVar6 = (undefined8 *)0x0;
    *param_6 = uVar4;
  }
LAB_0108201c:
  *param_5 = puVar6;
  return iVar3;
}

