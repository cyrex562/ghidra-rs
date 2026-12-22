
void lockTable(undefined8 *param_1,int param_2,int param_3,char param_4,undefined8 param_5)

{
  int iVar1;
  int *piVar2;
  undefined8 uVar3;
  int *piVar4;
  long lVar5;
  long lVar6;
  undefined8 *puVar7;
  
  puVar7 = (undefined8 *)param_1[0x14];
  if ((undefined8 *)param_1[0x14] == (undefined8 *)0x0) {
    puVar7 = param_1;
  }
  iVar1 = *(int *)(puVar7 + 0x11);
  piVar2 = (int *)puVar7[0x12];
  if (0 < iVar1) {
    piVar4 = piVar2;
    do {
      if ((*piVar4 == param_2) && (piVar4[1] == param_3)) {
        *(bool *)(piVar4 + 2) = param_4 != '\0' || (char)piVar4[2] != '\0';
        return;
      }
      piVar4 = piVar4 + 6;
    } while (piVar2 + (long)iVar1 * 6 != piVar4);
  }
  uVar3 = *puVar7;
  lVar5 = sqlite3DbRealloc(uVar3,piVar2,(long)((iVar1 * 3 + 3) * 8));
  if (lVar5 != 0) {
    puVar7[0x12] = lVar5;
    lVar6 = (long)*(int *)(puVar7 + 0x11);
    *(int *)(puVar7 + 0x11) = *(int *)(puVar7 + 0x11) + 1;
    *(int *)(lVar5 + lVar6 * 0x18) = param_2;
    *(int *)(lVar5 + 4 + lVar6 * 0x18) = param_3;
    *(char *)(lVar5 + 8 + lVar6 * 0x18) = param_4;
    *(undefined8 *)(lVar5 + 0x10 + lVar6 * 0x18) = param_5;
    return;
  }
  if (piVar2 != (int *)0x0) {
    sqlite3DbFreeNN(uVar3,piVar2);
  }
  puVar7[0x12] = 0;
  *(undefined4 *)(puVar7 + 0x11) = 0;
  sqlite3OomFault(*puVar7);
  return;
}

