
void sqlite3MaterializeView(long *param_1,undefined8 *param_2,long param_3,undefined4 param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  usize uVar3;
  ____u8 puVar4;
  long lVar5;
  long *plVar6;
  long lVar7;
  long lVar8;
  c_char *pcVar9;
  undefined1 local_88 [4];
  undefined4 local_84;
  undefined8 local_80;
  undefined4 local_78;
  undefined8 local_70;
  
  lVar8 = *param_1;
  if (param_2[0xc] == 0) {
    lVar5 = -0x8000;
  }
  else {
    lVar5 = -0x100000000;
    plVar6 = (long *)(*(long *)(lVar8 + 0x20) + 0x18);
    do {
      lVar7 = *plVar6;
      lVar5 = lVar5 + 0x100000000;
      plVar6 = plVar6 + 4;
    } while (lVar7 != param_2[0xc]);
    lVar5 = lVar5 >> 0x20;
  }
  if (param_3 == 0) {
    uVar1 = 0;
    lVar7 = lVar8;
  }
  else {
    uVar1 = exprDup(lVar8,param_3,0,0);
    lVar7 = *param_1;
  }
  puVar2 = (undefined8 *)sqlite3DbMallocRawNN(lVar7,0x78);
  if (puVar2 != (undefined8 *)0x0) {
    puVar2[10] = 0;
    puVar2[9] = 0;
    puVar2[2] = 0;
    puVar2[1] = 0;
    puVar2[4] = 0;
    puVar2[3] = 0;
    puVar2[0xe] = 0;
    puVar2[0xd] = 0;
    puVar2[0xc] = 0;
    puVar2[0xb] = 0;
    puVar2[8] = 0;
    puVar2[7] = 0;
    puVar2[6] = 0;
    puVar2[5] = 0;
    puVar2[2] = 0;
    puVar2[3] = 0;
    pcVar9 = (c_char *)*param_2;
    *(undefined4 *)(puVar2 + 9) = 0xffffffff;
    *puVar2 = 0x100000001;
    if (pcVar9 == (c_char *)0x0) {
      puVar4 = (____u8)0x0;
    }
    else {
      uVar3 = strlen(pcVar9);
      if (lVar8 == 0) {
        puVar4 = (____u8)sqlite3Malloc(uVar3 + 1);
      }
      else {
        puVar4 = (____u8)sqlite3DbMallocRawNN(lVar8,uVar3 + 1);
      }
      if (puVar4 != (____u8)0x0) {
        memcpyFast(puVar4,pcVar9,uVar3 + 1);
      }
    }
    lVar7 = *(long *)(lVar8 + 0x20);
    puVar2[3] = puVar4;
    pcVar9 = *(c_char **)(lVar7 + lVar5 * 0x20);
    if (pcVar9 == (c_char *)0x0) {
      puVar4 = (____u8)0x0;
    }
    else {
      uVar3 = strlen(pcVar9);
      puVar4 = (____u8)sqlite3DbMallocRawNN(lVar8,uVar3 + 1);
      if (puVar4 != (____u8)0x0) {
        memcpyFast(puVar4,pcVar9,uVar3 + 1);
      }
    }
    puVar2[2] = puVar4;
  }
  lVar5 = sqlite3SelectNew(param_1,0,puVar2,uVar1,0,0,0,0x20000,0);
  local_70 = 0;
  local_88[0] = 0xc;
  local_80 = 0;
  local_78 = 0;
  local_84 = param_4;
  sqlite3Select(param_1,lVar5,local_88);
  if (lVar5 == 0) {
    return;
  }
  clearSelect(lVar8,lVar5,1);
  return;
}

