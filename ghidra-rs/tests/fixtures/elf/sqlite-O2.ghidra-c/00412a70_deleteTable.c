
void deleteTable(long param_1,long *param_2)

{
  long *plVar1;
  long *plVar2;
  long lVar3;
  long *plVar4;
  undefined8 *puVar5;
  long lVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  
  puVar8 = (undefined8 *)param_2[2];
  while (puVar8 != (undefined8 *)0x0) {
    puVar5 = (undefined8 *)puVar8[5];
    if ((param_1 != 0) && (*(long *)(param_1 + 0x2f8) != 0)) {
      sqlite3FreeIndex(param_1,puVar8);
      puVar8 = puVar5;
      while( true ) {
        if (puVar8 == (undefined8 *)0x0) {
          if (*(char *)((long)param_2 + 0x3f) == '\0') goto LAB_00412c00;
          if (*(char *)((long)param_2 + 0x3f) != '\x01') goto LAB_00412b91;
          goto LAB_00412b19;
        }
        puVar5 = (undefined8 *)puVar8[5];
        if (*(long *)(param_1 + 0x2f8) == 0) break;
        sqlite3FreeIndex(param_1,puVar8);
        puVar8 = puVar5;
      }
    }
    if (*(char *)((long)param_2 + 0x3f) != '\x01') {
      sqlite3HashInsert(puVar8[6] + 0x20,*puVar8,0);
    }
    sqlite3FreeIndex(param_1,puVar8);
    puVar8 = puVar5;
  }
  if (*(char *)((long)param_2 + 0x3f) == '\0') {
LAB_00412c00:
    lVar3 = param_2[9];
    if (param_2[9] != 0) {
      while( true ) {
        if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
          lVar6 = *(long *)(lVar3 + 0x18);
          if (*(long *)(lVar3 + 0x20) == 0) {
            if (lVar6 == 0) {
              uVar7 = *(undefined8 *)(lVar3 + 0x10);
            }
            else {
              uVar7 = *(undefined8 *)(lVar6 + 0x10);
            }
            sqlite3HashInsert(param_2[0xc] + 0x50,uVar7);
          }
          else {
            *(long *)(*(long *)(lVar3 + 0x20) + 0x18) = lVar6;
          }
          if (*(long *)(lVar3 + 0x18) != 0) {
            *(undefined8 *)(*(long *)(lVar3 + 0x18) + 0x20) = *(undefined8 *)(lVar3 + 0x20);
          }
        }
        fkTriggerDelete(param_1,*(undefined8 *)(lVar3 + 0x30));
        fkTriggerDelete(param_1,*(undefined8 *)(lVar3 + 0x38));
        lVar6 = *(long *)(lVar3 + 8);
        sqlite3DbFreeNN(param_1,lVar3);
        if (lVar6 == 0) break;
        lVar3 = lVar6;
      }
    }
    goto LAB_00412ba7;
  }
  if (*(char *)((long)param_2 + 0x3f) != '\x01') {
LAB_00412b91:
    if (param_2[8] != 0) {
      clearSelect(param_1,param_2[8],1);
    }
    goto LAB_00412ba7;
  }
  if (param_1 == 0) {
LAB_00412ca9:
    plVar4 = (long *)param_2[10];
    param_2[10] = 0;
    while (plVar4 != (long *)0x0) {
      lVar3 = *plVar4;
      plVar2 = (long *)plVar4[5];
      plVar1 = plVar4;
      while (plVar4 = plVar2, lVar3 != 0) {
        plVar1[5] = *(long *)(lVar3 + 0x240);
        *(long **)(lVar3 + 0x240) = plVar1;
        if (plVar4 == (long *)0x0) goto LAB_00412b27;
        plVar2 = (long *)plVar4[5];
        plVar1 = plVar4;
        lVar3 = *plVar4;
      }
      param_2[10] = (long)plVar1;
      plVar1[5] = 0;
    }
  }
  else {
LAB_00412b19:
    if (*(long *)(param_1 + 0x2f8) == 0) goto LAB_00412ca9;
  }
LAB_00412b27:
  lVar3 = param_2[9];
  if (lVar3 != 0) {
    if (0 < (int)param_2[8]) {
      lVar6 = 0;
      do {
        if ((lVar6 != 1) && (*(long *)(lVar3 + lVar6 * 8) != 0)) {
          sqlite3DbFreeNN(param_1);
          lVar3 = param_2[9];
        }
        lVar6 = lVar6 + 1;
      } while ((int)lVar6 < (int)param_2[8]);
      if (lVar3 == 0) goto LAB_00412ba7;
    }
    sqlite3DbFreeNN(param_1,lVar3);
  }
LAB_00412ba7:
  sqlite3DeleteColumnNames(param_1,param_2);
  if (*param_2 != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (param_2[3] != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (param_2[4] != 0) {
    exprListDeleteNN(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

