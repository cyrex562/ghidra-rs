
int saveCursorPosition(char *param_1)

{
  long lVar1;
  int iVar2;
  long lVar3;
  
  iVar2 = 0xb13;
  if ((param_1[1] & 0x40U) == 0) {
    if (*param_1 == '\x02') {
      *param_1 = '\0';
    }
    else {
      param_1[4] = '\0';
      param_1[5] = '\0';
      param_1[6] = '\0';
      param_1[7] = '\0';
    }
    iVar2 = saveCursorKey();
    if (iVar2 == 0) {
      if (-1 < param_1[0x54]) {
        if (param_1[0x54] != '\0') {
          lVar3 = 0;
          do {
            lVar1 = lVar3 * 8;
            lVar3 = lVar3 + 1;
            sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + lVar1 + 0x90) + 0x70));
          } while ((int)lVar3 < (int)param_1[0x54]);
        }
        sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + 0x88) + 0x70));
        param_1[0x54] = -1;
      }
      *param_1 = '\x03';
    }
    param_1[1] = param_1[1] & 0xf1;
  }
  return iVar2;
}

