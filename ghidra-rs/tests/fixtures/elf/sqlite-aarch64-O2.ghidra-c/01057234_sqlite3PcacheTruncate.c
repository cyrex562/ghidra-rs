
void sqlite3PcacheTruncate(long *param_1,uint param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 *puVar4;
  
  if (param_1[8] == 0) {
    return;
  }
  puVar4 = (undefined8 *)*param_1;
  do {
    do {
      puVar1 = puVar4;
      if (puVar1 == (undefined8 *)0x0) {
        if (param_2 == 0) {
          if (((int)param_1[3] == 0) ||
             (puVar4 = (undefined8 *)(*DAT_01118628)(param_1[8],1,0), puVar4 == (undefined8 *)0x0))
          {
            param_2 = 0;
          }
          else {
            fastMemset((____u8)*puVar4,0,(long)*(int *)((long)param_1 + 0x24));
            param_2 = 1;
          }
        }
                    /* WARNING: Could not recover jumptable at 0x0105736c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_01118640)(param_1[8],param_2 + 1);
        return;
      }
      puVar4 = (undefined8 *)puVar1[7];
    } while (*(uint *)(puVar1 + 6) <= param_2);
    puVar2 = (undefined8 *)puVar1[3];
    lVar3 = puVar1[8];
    if ((undefined8 *)puVar2[2] == puVar1) {
      puVar2[2] = lVar3;
      if (puVar4 != (undefined8 *)0x0) goto LAB_0105729c;
LAB_010572b4:
      puVar2[1] = lVar3;
      if (lVar3 == 0) {
        *puVar2 = 0;
        *(undefined1 *)((long)puVar2 + 0x2d) = 2;
      }
      else {
LAB_010572bc:
        *(undefined8 **)(lVar3 + 0x38) = puVar4;
      }
    }
    else {
      if (puVar4 == (undefined8 *)0x0) goto LAB_010572b4;
LAB_0105729c:
      puVar4[8] = lVar3;
      if (lVar3 != 0) goto LAB_010572bc;
      *puVar2 = puVar4;
    }
    *(ushort *)((long)puVar1 + 0x34) = *(ushort *)((long)puVar1 + 0x34) & 0xfff0 | 1;
    if ((*(short *)((long)puVar1 + 0x36) == 0) && (*(char *)((long)puVar2 + 0x2c) != '\0')) {
      (*DAT_01118630)(puVar2[8],*puVar1,0);
    }
  } while( true );
}

