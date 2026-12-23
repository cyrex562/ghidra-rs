
undefined8 btreePrevious(byte *param_1)

{
  byte *pbVar1;
  undefined1 *puVar2;
  int iVar3;
  uint uVar4;
  char cVar5;
  byte bVar6;
  byte bVar7;
  short sVar8;
  ushort uVar9;
  undefined2 uVar10;
  undefined8 uVar11;
  byte bVar12;
  long lVar13;
  long *plVar14;
  long lVar15;
  code *pcVar16;
  long lVar17;
  undefined8 uVar18;
  long lVar19;
  
  pbVar1 = param_1 + 0x56;
  bVar12 = *param_1;
  do {
    if (bVar12 != 0) {
      if (2 < bVar12) {
        uVar11 = btreeRestoreCursorPosition(param_1);
        if ((int)uVar11 != 0) {
          return uVar11;
        }
        bVar12 = *param_1;
      }
      if (bVar12 == 2) {
        *param_1 = 0;
        if (*(int *)(param_1 + 4) < 0) {
          return 0;
        }
      }
      else if (bVar12 == 1) {
        return 0x65;
      }
    }
    lVar13 = *(long *)(param_1 + 0x88);
    if (*(char *)(lVar13 + 8) == '\0') {
      bVar12 = param_1[0x54];
      lVar15 = (long)(char)bVar12;
      if (0x12 < lVar15) {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,&DAT_01004379);
        return 0xb;
      }
      uVar9 = *(ushort *)(param_1 + 0x56);
      uVar11 = *(undefined8 *)(param_1 + 0x20);
      puVar2 = (undefined1 *)(*(long *)(lVar13 + 0x60) + (ulong)uVar9 * 2);
      bVar6 = param_1[2];
      bVar7 = param_1[1];
      uVar4 = *(uint *)(*(long *)(lVar13 + 0x50) +
                       (ulong)(CONCAT11(*puVar2,puVar2[1]) & *(ushort *)(lVar13 + 0x1a)));
      *(long *)(param_1 + lVar15 * 8 + 0x90) = lVar13;
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      uVar4 = (uVar4 & 0xff00ff00) >> 8 | (uVar4 & 0xff00ff) << 8;
      param_1[1] = bVar7 & 0xf9;
      *(ushort *)(param_1 + lVar15 * 2 + 0x58) = uVar9;
      param_1[0x56] = 0;
      param_1[0x57] = 0;
      param_1[0x54] = bVar12 + 1;
      uVar11 = getAndInitPage(uVar11,uVar4 >> 0x10 | uVar4 << 0x10,param_1 + 0x88,param_1,bVar6);
      if ((int)uVar11 == 0) {
        uVar11 = moveToRightmost(param_1);
        return uVar11;
      }
      return uVar11;
    }
    sVar8 = *(short *)pbVar1;
    if (sVar8 == 0) {
      do {
        while( true ) {
          bVar12 = param_1[0x54];
          if ((long)(char)bVar12 == 0) {
            *param_1 = 1;
            return 0x65;
          }
          param_1[0x46] = 0;
          param_1[0x47] = 0;
          uVar10 = *(undefined2 *)(pbVar1 + (long)(char)bVar12 * 2);
          param_1[0x54] = bVar12 - 1;
          *(undefined2 *)(param_1 + 0x56) = uVar10;
          uVar11 = *(undefined8 *)(param_1 + (long)(char)(bVar12 - 1) * 8 + 0x90);
          lVar13 = *(long *)(*(long *)(param_1 + 0x88) + 0x70);
          param_1[1] = param_1[1] & 0xf9;
          *(undefined8 *)(param_1 + 0x88) = uVar11;
          if ((*(byte *)(lVar13 + 0x34) >> 5 & 1) == 0) break;
          lVar15 = *(long *)(lVar13 + 0x28);
          iVar3 = *(int *)(lVar13 + 0x30);
          uVar11 = *(undefined8 *)(lVar13 + 8);
          lVar17 = *(long *)(lVar15 + 0xc0);
          plVar14 = *(long **)(lVar15 + 0x48);
          lVar19 = *plVar14;
          uVar18 = *(undefined8 *)(lVar15 + 0xa8);
          *(int *)(lVar15 + 0x98) = *(int *)(lVar15 + 0x98) + -1;
          pcVar16 = *(code **)(lVar19 + 0x90);
          *(long *)(lVar15 + 0xa8) = lVar13;
          *(undefined8 *)(lVar13 + 0x20) = uVar18;
          (*pcVar16)(plVar14,lVar17 * (ulong)(iVar3 - 1),uVar11);
          sVar8 = *(short *)pbVar1;
          if (sVar8 != 0) goto LAB_01075718;
        }
        sqlite3PcacheRelease();
        sVar8 = *(short *)pbVar1;
      } while (sVar8 == 0);
LAB_01075718:
      lVar13 = *(long *)(param_1 + 0x88);
    }
    cVar5 = *(char *)(lVar13 + 1);
    *(short *)pbVar1 = sVar8 + -1;
    if (cVar5 == '\0') {
      return 0;
    }
    if (*(char *)(lVar13 + 8) != '\0') {
      return 0;
    }
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    param_1[1] = param_1[1] & 0xf1;
    bVar12 = *param_1;
  } while( true );
}

