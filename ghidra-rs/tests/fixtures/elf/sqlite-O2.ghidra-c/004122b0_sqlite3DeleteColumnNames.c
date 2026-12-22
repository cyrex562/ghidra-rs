
void sqlite3DeleteColumnNames(long param_1,long param_2)

{
  char cVar1;
  undefined8 *puVar2;
  ulong *puVar3;
  int iVar4;
  
  puVar3 = *(ulong **)(param_2 + 8);
  if (puVar3 == (ulong *)0x0) {
    return;
  }
  if (0 < *(short *)(param_2 + 0x36)) {
    iVar4 = 0;
    do {
      puVar2 = (undefined8 *)*puVar3;
      if (puVar2 != (undefined8 *)0x0) {
        if (param_1 == 0) {
LAB_0041231e:
          sqlite3_free();
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(undefined8 **)(param_1 + 0x1e8) <= puVar2) goto LAB_0041231e;
          if (puVar2 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0041231e;
            *puVar2 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar2;
          }
          else {
            *puVar2 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar2;
          }
        }
        else {
          measureAllocationSize(param_1,puVar2);
        }
      }
      iVar4 = iVar4 + 1;
      puVar3 = puVar3 + 2;
    } while (iVar4 < *(short *)(param_2 + 0x36));
    puVar3 = *(ulong **)(param_2 + 8);
    if (puVar3 == (ulong *)0x0) {
      cVar1 = *(char *)(param_2 + 0x3f);
      goto joined_r0x00412390;
    }
  }
  sqlite3DbFreeNN(param_1,puVar3);
  cVar1 = *(char *)(param_2 + 0x3f);
joined_r0x00412390:
  if ((cVar1 == '\0') && (*(long *)(param_2 + 0x50) != 0)) {
    exprListDeleteNN(param_1);
  }
  if ((param_1 == 0) || (*(long *)(param_1 + 0x2f8) == 0)) {
    *(undefined8 *)(param_2 + 8) = 0;
    *(undefined2 *)(param_2 + 0x36) = 0;
    if (*(char *)(param_2 + 0x3f) == '\0') {
      *(undefined8 *)(param_2 + 0x50) = 0;
      return;
    }
  }
  return;
}

