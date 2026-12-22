
int sqlite3BtreeTripAllCursors(undefined8 *param_1,undefined4 param_2,int param_3)

{
  long lVar1;
  byte bVar2;
  int iVar3;
  long lVar4;
  byte *pbVar5;
  
  if (param_1 != (undefined8 *)0x0) {
    pbVar5 = *(byte **)(param_1[1] + 0x10);
    *(undefined8 *)(param_1[1] + 8) = *param_1;
    for (; pbVar5 != (byte *)0x0; pbVar5 = *(byte **)(pbVar5 + 0x28)) {
      if (param_3 != 0) {
        while ((pbVar5[1] & 1) == 0) {
          if (((*pbVar5 & 0xfd) == 0) && (iVar3 = saveCursorPosition(pbVar5), iVar3 != 0)) {
            sqlite3BtreeTripAllCursors(param_1,iVar3,0);
            return iVar3;
          }
          bVar2 = pbVar5[0x54];
          if (-1 < (char)bVar2) goto LAB_00454061;
          pbVar5 = *(byte **)(pbVar5 + 0x28);
          if (pbVar5 == (byte *)0x0) {
            return 0;
          }
        }
      }
      sqlite3_free(*(undefined8 *)(pbVar5 + 0x18));
      bVar2 = pbVar5[0x54];
      *pbVar5 = 4;
      pbVar5[0x18] = 0;
      pbVar5[0x19] = 0;
      pbVar5[0x1a] = 0;
      pbVar5[0x1b] = 0;
      pbVar5[0x1c] = 0;
      pbVar5[0x1d] = 0;
      pbVar5[0x1e] = 0;
      pbVar5[0x1f] = 0;
      *(undefined4 *)(pbVar5 + 4) = param_2;
      if (-1 < (char)bVar2) {
LAB_00454061:
        if (bVar2 != 0) {
          lVar4 = 0;
          do {
            lVar1 = lVar4 * 8;
            lVar4 = lVar4 + 1;
            sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(pbVar5 + lVar1 + 0x90) + 0x70));
          } while ((int)lVar4 < (int)(char)pbVar5[0x54]);
        }
        sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(pbVar5 + 0x88) + 0x70));
        pbVar5[0x54] = 0xff;
      }
    }
  }
  return 0;
}

