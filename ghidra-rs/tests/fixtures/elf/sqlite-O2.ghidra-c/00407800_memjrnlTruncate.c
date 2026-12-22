
undefined8 memjrnlTruncate(long param_1,long param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  long lVar3;
  long lVar4;
  undefined8 *puVar5;
  
  if (*(long *)(param_1 + 0x18) <= param_2) {
    return 0;
  }
  puVar5 = *(undefined8 **)(param_1 + 0x10);
  if (param_2 == 0) {
    while (puVar5 != (undefined8 *)0x0) {
      puVar2 = (undefined8 *)*puVar5;
      sqlite3_free(puVar5);
      puVar5 = puVar2;
    }
    *(undefined8 *)(param_1 + 0x10) = 0;
  }
  else {
    lVar4 = (long)*(int *)(param_1 + 8);
    if (puVar5 != (undefined8 *)0x0) {
      if (lVar4 <= param_2) {
        lVar3 = lVar4;
        do {
          puVar5 = (undefined8 *)*puVar5;
          lVar3 = lVar3 + lVar4;
          if (puVar5 == (undefined8 *)0x0) goto LAB_00407898;
        } while (lVar3 <= param_2);
      }
      if (puVar5 != (undefined8 *)0x0) {
        puVar2 = (undefined8 *)*puVar5;
        while (puVar2 != (undefined8 *)0x0) {
          puVar1 = (undefined8 *)*puVar2;
          sqlite3_free(puVar2);
          puVar2 = puVar1;
        }
        *puVar5 = 0;
        goto LAB_0040789a;
      }
    }
  }
LAB_00407898:
  puVar5 = (undefined8 *)0x0;
LAB_0040789a:
  *(undefined8 **)(param_1 + 0x20) = puVar5;
  *(long *)(param_1 + 0x18) = param_2;
  *(undefined8 *)(param_1 + 0x30) = 0;
  *(undefined8 *)(param_1 + 0x28) = 0;
  return 0;
}

