
void sqlite3VdbeClearObject(long param_1,long param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  if ((*(long *)(param_2 + 0xa0) != 0) && (*(ushort *)(param_2 + 200) != 0)) {
    releaseMemArray_part_0(*(long *)(param_2 + 0xa0),(uint)*(ushort *)(param_2 + 200) * 2);
  }
  puVar2 = *(undefined8 **)(param_2 + 0x120);
joined_r0x004150ca:
  if (puVar2 == (undefined8 *)0x0) {
    if (*(int *)(param_2 + 0x24) != 0x16bceaa5) {
      if ((*(long *)(param_2 + 0x88) != 0) && (*(short *)(param_2 + 0x20) != 0)) {
        releaseMemArray_part_0();
      }
      if (*(long *)(param_2 + 0xb8) != 0) {
        sqlite3DbFreeNN(param_1);
      }
      if (*(long *)(param_2 + 0x100) != 0) {
        sqlite3DbFreeNN(param_1);
      }
    }
    vdbeFreeOpArray(param_1,*(undefined8 *)(param_2 + 0x90),*(undefined4 *)(param_2 + 0x98));
    if (*(long *)(param_2 + 0xa0) != 0) {
      sqlite3DbFreeNN(param_1);
    }
    if (*(long *)(param_2 + 0xf8) == 0) {
      return;
    }
    sqlite3DbFreeNN(param_1);
    return;
  }
  puVar1 = (undefined8 *)puVar2[5];
  vdbeFreeOpArray(param_1,*puVar2,*(undefined4 *)(puVar2 + 1));
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar2);
      puVar2 = puVar1;
      goto joined_r0x004150ca;
    }
    if (*(undefined8 **)(param_1 + 0x1e8) <= puVar2) goto LAB_00415118;
    if (*(undefined8 **)(param_1 + 0x1d8) <= puVar2) {
      *puVar2 = *(undefined8 *)(param_1 + 0x1d0);
      *(undefined8 **)(param_1 + 0x1d0) = puVar2;
      puVar2 = puVar1;
      goto joined_r0x004150ca;
    }
    if (*(undefined8 **)(param_1 + 0x1e0) <= puVar2) {
      *puVar2 = *(undefined8 *)(param_1 + 0x1c0);
      *(undefined8 **)(param_1 + 0x1c0) = puVar2;
      puVar2 = puVar1;
      goto joined_r0x004150ca;
    }
  }
LAB_00415118:
  sqlite3_free(puVar2);
  puVar2 = puVar1;
  goto joined_r0x004150ca;
}

