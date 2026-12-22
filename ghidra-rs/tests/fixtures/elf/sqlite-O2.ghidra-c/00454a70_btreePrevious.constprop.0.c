
undefined8 btreePrevious_constprop_0(byte *param_1)

{
  byte bVar1;
  ushort uVar2;
  undefined2 uVar3;
  uint uVar4;
  undefined8 uVar5;
  long lVar6;
  
  do {
    bVar1 = *param_1;
    if (bVar1 != 0) {
      if (bVar1 < 3) {
        if (bVar1 == 1) {
          return 0x65;
        }
      }
      else {
        uVar5 = btreeRestoreCursorPosition(param_1);
        if ((int)uVar5 != 0) {
          return uVar5;
        }
        if (*param_1 == 1) {
          return 0x65;
        }
        if (*param_1 != 2) goto LAB_00454aa0;
      }
      *param_1 = 0;
      if (*(int *)(param_1 + 4) < 0) {
        return 0;
      }
    }
LAB_00454aa0:
    lVar6 = *(long *)(param_1 + 0x88);
    uVar2 = *(ushort *)(param_1 + 0x56);
    if (*(char *)(lVar6 + 8) == '\0') {
      uVar2 = *(ushort *)(*(long *)(lVar6 + 0x60) + (ulong)((uint)uVar2 * 2));
      uVar4 = *(uint *)(*(long *)(lVar6 + 0x50) +
                       (ulong)((uVar2 << 8 | uVar2 >> 8) & *(ushort *)(lVar6 + 0x1a)));
      uVar5 = moveToChild(param_1,uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 |
                                  uVar4 << 0x18);
      if ((int)uVar5 == 0) {
        uVar5 = moveToRightmost(param_1);
        return uVar5;
      }
      return uVar5;
    }
    if (uVar2 == 0) {
      do {
        bVar1 = param_1[0x54];
        if (bVar1 == 0) {
          *param_1 = 1;
          return 0x65;
        }
        param_1[1] = param_1[1] & 0xf9;
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        uVar3 = *(undefined2 *)(param_1 + (long)((char)bVar1 + -1) * 2 + 0x58);
        param_1[0x54] = bVar1 - 1;
        uVar5 = *(undefined8 *)(param_1 + (long)(char)(bVar1 - 1) * 8 + 0x90);
        *(undefined2 *)(param_1 + 0x56) = uVar3;
        lVar6 = *(long *)(param_1 + 0x88);
        *(undefined8 *)(param_1 + 0x88) = uVar5;
        sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar6 + 0x70));
        uVar2 = *(ushort *)(param_1 + 0x56);
      } while (uVar2 == 0);
      lVar6 = *(long *)(param_1 + 0x88);
    }
    *(ushort *)(param_1 + 0x56) = uVar2 - 1;
    if (*(char *)(lVar6 + 1) == '\0') {
      return 0;
    }
    if (*(char *)(lVar6 + 8) != '\0') {
      return 0;
    }
    param_1[1] = param_1[1] & 0xf1;
    param_1[0x46] = 0;
    param_1[0x47] = 0;
  } while( true );
}

