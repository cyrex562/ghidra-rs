
void sqlite3CloseSavepoints(long param_1)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  
  puVar2 = *(undefined8 **)(param_1 + 0x2d0);
  do {
    while( true ) {
      while( true ) {
        if (puVar2 == (undefined8 *)0x0) {
          *(undefined8 *)(param_1 + 0x2e0) = 0;
          *(undefined1 *)(param_1 + 0x69) = 0;
          return;
        }
        puVar1 = (undefined8 *)puVar2[3];
        *(undefined8 **)(param_1 + 0x2d0) = puVar1;
        if (*(long *)(param_1 + 0x2f8) == 0) break;
        measureAllocationSize(param_1,puVar2);
        puVar2 = *(undefined8 **)(param_1 + 0x2d0);
      }
      if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) break;
LAB_0040fd80:
      sqlite3_free();
      puVar2 = *(undefined8 **)(param_1 + 0x2d0);
    }
    if (puVar2 < *(undefined8 **)(param_1 + 0x1d8)) {
      if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0040fd80;
      *puVar2 = *(undefined8 *)(param_1 + 0x1c0);
      *(undefined8 **)(param_1 + 0x1c0) = puVar2;
      puVar2 = puVar1;
    }
    else {
      *puVar2 = *(undefined8 *)(param_1 + 0x1d0);
      *(undefined8 **)(param_1 + 0x1d0) = puVar2;
      puVar2 = puVar1;
    }
  } while( true );
}

