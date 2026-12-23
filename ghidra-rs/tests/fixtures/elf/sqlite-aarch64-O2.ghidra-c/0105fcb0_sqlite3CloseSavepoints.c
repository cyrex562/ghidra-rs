
void sqlite3CloseSavepoints(long param_1)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  
  puVar2 = *(undefined8 **)(param_1 + 0x2d0);
  do {
    if (puVar2 == (undefined8 *)0x0) {
      *(undefined8 *)(param_1 + 0x2e0) = 0;
      *(undefined1 *)(param_1 + 0x69) = 0;
      return;
    }
    *(undefined8 *)(param_1 + 0x2d0) = puVar2[3];
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (puVar2 < *(undefined8 **)(param_1 + 0x1e8)) {
        if (puVar2 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0105fd2c;
          uVar3 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar2;
          *puVar2 = uVar3;
        }
        else {
          uVar3 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar2;
          *puVar2 = uVar3;
        }
      }
      else {
LAB_0105fd2c:
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(puVar2);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar2);
      }
    }
    else {
      measureAllocationSize(param_1);
    }
    puVar2 = *(undefined8 **)(param_1 + 0x2d0);
  } while( true );
}

