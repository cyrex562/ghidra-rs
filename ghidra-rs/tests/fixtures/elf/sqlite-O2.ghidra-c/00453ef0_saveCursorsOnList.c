
undefined8 saveCursorsOnList(byte *param_1,int param_2,byte *param_3)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  
  do {
    if (param_1 != param_3) {
      if (param_2 == 0) {
LAB_00453f1a:
        if ((*param_1 & 0xfd) == 0) {
          uVar2 = saveCursorPosition(param_1);
          if ((int)uVar2 != 0) {
            return uVar2;
          }
        }
        else if (-1 < (char)param_1[0x54]) {
          if (param_1[0x54] != 0) {
            lVar3 = 0;
            do {
              lVar1 = lVar3 * 8;
              lVar3 = lVar3 + 1;
              sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + lVar1 + 0x90) + 0x70));
            } while ((int)lVar3 < (int)(char)param_1[0x54]);
          }
          sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + 0x88) + 0x70));
          param_1[0x54] = 0xff;
        }
      }
      else {
        do {
          if (*(int *)(param_1 + 0x50) == param_2) goto LAB_00453f1a;
          param_1 = *(byte **)(param_1 + 0x28);
          if (param_1 == (byte *)0x0) {
            return 0;
          }
        } while (param_1 != param_3);
      }
    }
    param_1 = *(byte **)(param_1 + 0x28);
    if (param_1 == (byte *)0x0) {
      return 0;
    }
  } while( true );
}

