
void renameParseCleanup(long *param_1)

{
  int *piVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  
  lVar2 = param_1[2];
  lVar3 = *param_1;
  if (lVar2 != 0) {
    if ((*(int *)(lVar2 + 0x24) == 0x2df20da3) || (*(int *)(lVar2 + 0x24) == 0x319c2973)) {
      sqlite3VdbeReset(lVar2);
    }
    sqlite3VdbeDelete(lVar2);
  }
  if (param_1[0x27] == 0) goto LAB_00464323;
  if ((lVar3 == 0) || (*(long *)(lVar3 + 0x2f8) == 0)) {
    piVar1 = (int *)(param_1[0x27] + 0x2c);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 != 0) goto LAB_00464323;
    deleteTable(lVar3);
  }
  else {
    deleteTable(lVar3);
  }
  lVar2 = param_1[0x28];
  while (lVar2 != 0) {
    param_1[0x28] = *(long *)(lVar2 + 0x28);
    sqlite3FreeIndex(lVar3);
LAB_00464323:
    lVar2 = param_1[0x28];
  }
  if ((param_1[0x29] != 0) && (*(char *)(param_1[0x29] + 0x12) == '\0')) {
    sqlite3DeleteTrigger_part_0(lVar3);
  }
  if (param_1[1] != 0) {
    sqlite3DbFreeNN(lVar3);
  }
  puVar6 = (undefined8 *)param_1[0x31];
  if (puVar6 != (undefined8 *)0x0) {
    puVar4 = (undefined8 *)puVar6[3];
    if (lVar3 != 0) {
      do {
        puVar5 = puVar4;
        if (*(long *)(lVar3 + 0x2f8) == 0) {
          if (puVar6 < *(undefined8 **)(lVar3 + 0x1e8)) {
            if (puVar6 < *(undefined8 **)(lVar3 + 0x1d8)) {
              if (puVar6 < *(undefined8 **)(lVar3 + 0x1e0)) goto LAB_004643cf;
              *puVar6 = *(undefined8 *)(lVar3 + 0x1c0);
              *(undefined8 **)(lVar3 + 0x1c0) = puVar6;
            }
            else {
              *puVar6 = *(undefined8 *)(lVar3 + 0x1d0);
              *(undefined8 **)(lVar3 + 0x1d0) = puVar6;
            }
          }
          else {
LAB_004643cf:
            sqlite3_free(puVar6);
          }
        }
        else {
          measureAllocationSize(lVar3,puVar6);
        }
        if (puVar5 == (undefined8 *)0x0) goto LAB_0046439c;
        puVar4 = (undefined8 *)puVar5[3];
        puVar6 = puVar5;
      } while( true );
    }
    sqlite3_free(puVar6);
    while (puVar4 != (undefined8 *)0x0) {
      lVar2 = puVar4[3];
      sqlite3_free(puVar4);
      if (lVar2 == 0) break;
      puVar4 = *(undefined8 **)(lVar2 + 0x18);
      sqlite3_free(lVar2);
    }
  }
LAB_0046439c:
  sqlite3ParserReset(param_1);
  return;
}

