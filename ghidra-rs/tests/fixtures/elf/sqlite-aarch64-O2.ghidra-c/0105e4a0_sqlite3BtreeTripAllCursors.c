
int sqlite3BtreeTripAllCursors(undefined8 *param_1,undefined4 param_2,int param_3)

{
  int iVar1;
  int iVar2;
  undefined1 *puVar3;
  long lVar4;
  byte *pbVar5;
  
  if (param_1 != (undefined8 *)0x0) {
    pbVar5 = *(byte **)(param_1[1] + 0x10);
    *(undefined8 *)(param_1[1] + 8) = *param_1;
    for (; pbVar5 != (byte *)0x0; pbVar5 = *(byte **)(pbVar5 + 0x28)) {
      if ((param_3 == 0) || ((pbVar5[1] & 1) != 0)) {
        lVar4 = *(long *)(pbVar5 + 0x18);
        if (lVar4 != 0) {
          if (sqlite3Config != 0) {
            iVar1 = (*DAT_01118580)(lVar4);
            sqlite3Stat = sqlite3Stat - iVar1;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar4);
        }
        pbVar5[0x18] = 0;
        pbVar5[0x19] = 0;
        pbVar5[0x1a] = 0;
        pbVar5[0x1b] = 0;
        pbVar5[0x1c] = 0;
        pbVar5[0x1d] = 0;
        pbVar5[0x1e] = 0;
        pbVar5[0x1f] = 0;
        *pbVar5 = 4;
        *(undefined4 *)(pbVar5 + 4) = param_2;
      }
      else if ((*pbVar5 & 0xfd) == 0) {
        if ((pbVar5[1] >> 6 & 1) != 0) {
          iVar1 = 0xb13;
LAB_0105e5f0:
          puVar3 = *(undefined1 **)(param_1[1] + 0x10);
          *(undefined8 *)(param_1[1] + 8) = *param_1;
          for (; puVar3 != (undefined1 *)0x0; puVar3 = *(undefined1 **)(puVar3 + 0x28)) {
            lVar4 = *(long *)(puVar3 + 0x18);
            if (lVar4 != 0) {
              if (sqlite3Config != 0) {
                iVar2 = (*DAT_01118580)(lVar4);
                sqlite3Stat = sqlite3Stat - iVar2;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(lVar4);
            }
            *(undefined8 *)(puVar3 + 0x18) = 0;
            *puVar3 = 4;
            *(int *)(puVar3 + 4) = iVar1;
            btreeReleaseAllCursorPages(puVar3);
          }
          return iVar1;
        }
        if (*pbVar5 == 2) {
          *pbVar5 = 0;
        }
        else {
          pbVar5[4] = 0;
          pbVar5[5] = 0;
          pbVar5[6] = 0;
          pbVar5[7] = 0;
        }
        iVar1 = saveCursorKey(pbVar5);
        if (iVar1 != 0) {
          pbVar5[1] = pbVar5[1] & 0xf1;
          goto LAB_0105e5f0;
        }
        btreeReleaseAllCursorPages(pbVar5);
        *pbVar5 = 3;
        pbVar5[1] = pbVar5[1] & 0xf1;
      }
      btreeReleaseAllCursorPages(pbVar5);
    }
  }
  return 0;
}

