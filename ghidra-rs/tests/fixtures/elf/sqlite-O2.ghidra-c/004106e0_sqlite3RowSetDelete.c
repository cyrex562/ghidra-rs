
void sqlite3RowSetDelete(undefined8 *param_1)

{
  long lVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  
  lVar1 = param_1[1];
  puVar3 = (undefined8 *)*param_1;
joined_r0x004106f7:
  if (puVar3 == (undefined8 *)0x0) {
    *param_1 = 0;
    param_1[5] = 0;
    *(undefined4 *)(param_1 + 6) = 0x10000;
    *(undefined1 (*) [16])(param_1 + 2) = (undefined1  [16])0x0;
    sqlite3DbFreeNN(lVar1,param_1);
    return;
  }
  puVar2 = (undefined8 *)*puVar3;
  if (lVar1 != 0) {
    if (*(long *)(lVar1 + 0x2f8) != 0) {
      measureAllocationSize();
      lVar1 = param_1[1];
      puVar3 = puVar2;
      goto joined_r0x004106f7;
    }
    if (puVar3 < *(undefined8 **)(lVar1 + 0x1e8)) {
      if (puVar3 < *(undefined8 **)(lVar1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(lVar1 + 0x1e0)) goto LAB_0041071b;
        *puVar3 = *(undefined8 *)(lVar1 + 0x1c0);
        *(undefined8 **)(lVar1 + 0x1c0) = puVar3;
        puVar3 = puVar2;
      }
      else {
        *puVar3 = *(undefined8 *)(lVar1 + 0x1d0);
        *(undefined8 **)(lVar1 + 0x1d0) = puVar3;
        puVar3 = puVar2;
      }
      goto joined_r0x004106f7;
    }
  }
LAB_0041071b:
  sqlite3_free(puVar3);
  lVar1 = param_1[1];
  puVar3 = puVar2;
  goto joined_r0x004106f7;
}

