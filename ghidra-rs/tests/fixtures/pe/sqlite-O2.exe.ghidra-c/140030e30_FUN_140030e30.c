
void FUN_140030e30(longlong param_1)

{
  int iVar1;
  undefined8 *puVar2;
  
  puVar2 = *(undefined8 **)(param_1 + 0x2d8);
  do {
    while( true ) {
      while( true ) {
        if (puVar2 == (undefined8 *)0x0) {
          *(undefined8 *)(param_1 + 0x2e8) = 0;
          *(undefined1 *)(param_1 + 0x69) = 0;
          return;
        }
        *(undefined8 *)(param_1 + 0x2d8) = puVar2[3];
        if (*(longlong *)(param_1 + 0x300) == 0) break;
        FUN_14001cf80(param_1,(ulonglong)puVar2);
        puVar2 = *(undefined8 **)(param_1 + 0x2d8);
      }
      if (puVar2 < *(undefined8 **)(param_1 + 0x1f0)) break;
LAB_140030ea0:
      if (DAT_14011ca28 != 0) {
        iVar1 = (*DAT_14011ca60)(puVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar2);
      puVar2 = *(undefined8 **)(param_1 + 0x2d8);
    }
    if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) {
      if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140030ea0;
      *puVar2 = *(undefined8 *)(param_1 + 0x1c8);
      *(undefined8 **)(param_1 + 0x1c8) = puVar2;
      puVar2 = *(undefined8 **)(param_1 + 0x2d8);
    }
    else {
      *puVar2 = *(undefined8 *)(param_1 + 0x1d8);
      *(undefined8 **)(param_1 + 0x1d8) = puVar2;
      puVar2 = *(undefined8 **)(param_1 + 0x2d8);
    }
  } while( true );
}

