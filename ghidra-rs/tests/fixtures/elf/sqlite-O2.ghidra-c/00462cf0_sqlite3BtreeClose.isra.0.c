
void sqlite3BtreeClose_isra_0(undefined8 *param_1)

{
  int iVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 *puVar4;
  
  puVar2 = (undefined8 *)param_1[1];
  puVar2[1] = *param_1;
  sqlite3BtreeRollback_isra_0(param_1,0,0);
  if (*(char *)((long)param_1 + 0x11) != '\0') {
    iVar1 = *(int *)(puVar2 + 0xd);
    *(int *)(puVar2 + 0xd) = iVar1 + -1;
    if (0 < iVar1 + -1) goto LAB_00462d24;
    puVar4 = sqlite3SharedCacheList;
    if (puVar2 == sqlite3SharedCacheList) {
      sqlite3SharedCacheList = (undefined8 *)puVar2[0xe];
    }
    else {
      while (puVar4 != (undefined8 *)0x0) {
        if (puVar2 == (undefined8 *)puVar4[0xe]) {
          puVar4[0xe] = puVar2[0xe];
          break;
        }
        puVar4 = (undefined8 *)puVar4[0xe];
      }
    }
  }
  sqlite3PagerClose_isra_0(*puVar2,*param_1);
  if ((code *)puVar2[10] == (code *)0x0) {
LAB_00462d80:
    if (puVar2[9] != 0) {
      sqlite3_free();
    }
  }
  else if (puVar2[9] != 0) {
    (*(code *)puVar2[10])();
    goto LAB_00462d80;
  }
  if (puVar2[0x11] != 0) {
    puVar2[0x11] = puVar2[0x11] + -4;
    pcache1Free();
    puVar2[0x11] = 0;
  }
  sqlite3_free(puVar2);
LAB_00462d24:
  lVar3 = param_1[5];
  if (lVar3 != 0) {
    *(undefined8 *)(lVar3 + 0x20) = param_1[4];
  }
  if (param_1[4] != 0) {
    *(long *)(param_1[4] + 0x28) = lVar3;
  }
  sqlite3_free(param_1);
  return;
}

