
void sqlite3IdListDelete_part_0(long param_1,long *param_2)

{
  undefined8 *puVar1;
  long lVar2;
  long lVar3;
  
  if ((int)param_2[1] < 1) {
    lVar3 = *param_2;
  }
  else {
    lVar3 = *param_2;
    lVar2 = 0;
    do {
      puVar1 = *(undefined8 **)(lVar3 + lVar2 * 0x10);
      if (puVar1 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_00410b9a:
          sqlite3_free();
          lVar3 = *param_2;
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar1) goto LAB_00410b9a;
          if (puVar1 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_00410b9a;
            *puVar1 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar1;
          }
          else {
            *puVar1 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar1;
          }
        }
        else {
          measureAllocationSize(param_1,puVar1);
          lVar3 = *param_2;
        }
      }
      lVar2 = lVar2 + 1;
    } while ((int)lVar2 < (int)param_2[1]);
  }
  if (lVar3 != 0) {
    sqlite3DbFreeNN(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

