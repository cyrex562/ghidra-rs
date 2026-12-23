
void sqlite3PcacheCleanAll(long *param_1)

{
  undefined8 *puVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  
  puVar1 = (undefined8 *)*param_1;
  do {
    if (puVar1 == (undefined8 *)0x0) {
      return;
    }
    plVar2 = (long *)puVar1[3];
    lVar3 = puVar1[8];
    if ((undefined8 *)plVar2[2] == puVar1) {
      plVar2[2] = lVar3;
      lVar4 = puVar1[7];
      if (lVar4 == 0) goto LAB_010574cc;
LAB_010574b0:
      *(long *)(lVar4 + 0x40) = lVar3;
      if (lVar3 == 0) {
        *plVar2 = lVar4;
      }
      else {
LAB_010574d4:
        *(long *)(lVar3 + 0x38) = lVar4;
      }
    }
    else {
      lVar4 = puVar1[7];
      if (lVar4 != 0) goto LAB_010574b0;
LAB_010574cc:
      plVar2[1] = lVar3;
      if (lVar3 != 0) goto LAB_010574d4;
      *plVar2 = 0;
      *(undefined1 *)((long)plVar2 + 0x2d) = 2;
    }
    *(ushort *)((long)puVar1 + 0x34) = *(ushort *)((long)puVar1 + 0x34) & 0xfff0 | 1;
    if ((*(short *)((long)puVar1 + 0x36) == 0) && (*(char *)((long)plVar2 + 0x2c) != '\0')) {
      (*DAT_01118630)(plVar2[8],*puVar1,0);
    }
    puVar1 = (undefined8 *)*param_1;
  } while( true );
}

