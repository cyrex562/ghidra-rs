
undefined8 sqlite3BtreeTableMoveto(char *param_1,long param_2,uint param_3,undefined4 *param_4)

{
  undefined1 *puVar1;
  long lVar2;
  char cVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  char cVar7;
  ushort uVar8;
  ushort uVar9;
  undefined2 uVar10;
  undefined8 uVar11;
  char *pcVar12;
  undefined4 uVar13;
  uint uVar14;
  char *pcVar15;
  byte *pbVar16;
  long lVar17;
  int iVar18;
  int iVar19;
  long lVar20;
  int iVar21;
  long local_68;
  
  if ((*param_1 == '\0') && (((byte)param_1[1] >> 1 & 1) != 0)) {
    lVar17 = *(long *)(param_1 + 0x30);
    if (lVar17 == param_2) {
      *param_4 = 0;
      return 0;
    }
    if (lVar17 < param_2) {
      if (((byte)param_1[1] >> 3 & 1) != 0) goto LAB_0106ebd4;
      if (lVar17 + 1 == param_2) {
        *param_4 = 0;
        uVar11 = sqlite3BtreeNext(param_1);
        if ((int)uVar11 != 0x65) {
          if ((int)uVar11 != 0) {
            return uVar11;
          }
          getCellInfo(param_1);
          if (*(long *)(param_1 + 0x30) == param_2) {
            return 0;
          }
        }
      }
    }
  }
  uVar11 = moveToRoot(param_1);
  if ((int)uVar11 != 0x10) {
    if ((int)uVar11 != 0) {
      return uVar11;
    }
LAB_0106e9a0:
    lVar20 = *(long *)(param_1 + 0x88);
    iVar19 = 0;
    uVar8 = *(ushort *)(lVar20 + 0x18);
    lVar17 = *(long *)(lVar20 + 0x60);
    lVar2 = *(long *)(lVar20 + 0x68);
    uVar9 = *(ushort *)(lVar20 + 0x1a);
    cVar3 = *(char *)(lVar20 + 2);
    iVar18 = uVar8 - 1;
    iVar21 = iVar18 >> ((param_3 ^ 1) & 0x1f);
    *(short *)(param_1 + 0x56) = (short)iVar21;
    do {
      puVar1 = (undefined1 *)(lVar17 + (long)iVar21 * 2);
      pcVar12 = (char *)(lVar2 + (ulong)(CONCAT11(*puVar1,puVar1[1]) & uVar9));
      if (cVar3 != '\0') {
        while (pcVar15 = pcVar12 + 1, *pcVar12 < '\0') {
          pcVar12 = pcVar15;
          if (*(char **)(lVar20 + 0x58) <= pcVar15) {
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x115de,&DAT_01004379);
            return 0xb;
          }
        }
        pcVar12 = pcVar12 + 1;
      }
      sqlite3GetVarint(pcVar12,&local_68);
      uVar10 = (undefined2)iVar21;
      if (local_68 < param_2) {
        iVar19 = iVar21 + 1;
        if (iVar18 <= iVar21) goto LAB_0106ea48;
      }
      else {
        if (local_68 <= param_2) {
          cVar3 = *(char *)(lVar20 + 8);
          *(undefined2 *)(param_1 + 0x56) = uVar10;
          if (cVar3 != '\0') {
            *(long *)(param_1 + 0x30) = local_68;
            param_1[0x46] = '\0';
            param_1[0x47] = '\0';
            param_1[1] = param_1[1] | 2;
            *param_4 = 0;
            return 0;
          }
          goto LAB_0106ea70;
        }
        if (iVar21 <= iVar19) {
          uVar13 = 1;
          goto LAB_0106ea68;
        }
        iVar18 = iVar21 + -1;
      }
      iVar21 = iVar18 + iVar19 >> 1;
    } while( true );
  }
LAB_0106ebd4:
  *param_4 = 0xffffffff;
  return 0;
LAB_0106ea48:
  uVar13 = 0xffffffff;
LAB_0106ea68:
  iVar21 = iVar19;
  if (*(char *)(lVar20 + 8) != '\0') {
    uVar11 = 0;
    *(undefined2 *)(param_1 + 0x56) = uVar10;
    *param_4 = uVar13;
    goto LAB_0106ec40;
  }
LAB_0106ea70:
  if (iVar21 < (int)(uint)uVar8) {
    puVar1 = (undefined1 *)(lVar17 + (long)iVar21 * 2);
    pbVar16 = (byte *)(*(long *)(lVar20 + 0x50) + (ulong)(CONCAT11(*puVar1,puVar1[1]) & uVar9));
    uVar14 = (uint)*pbVar16 << 0x18 | (uint)pbVar16[1] << 0x10;
    bVar4 = pbVar16[2];
    pbVar16 = pbVar16 + 3;
  }
  else {
    lVar17 = *(long *)(lVar20 + 0x50) + (ulong)*(byte *)(lVar20 + 9);
    uVar14 = (uint)*(byte *)(lVar17 + 8) << 0x18 | (uint)*(byte *)(lVar17 + 9) << 0x10;
    bVar4 = *(byte *)(lVar17 + 10);
    pbVar16 = (byte *)(lVar17 + 0xb);
  }
  cVar3 = param_1[0x54];
  lVar17 = (long)cVar3;
  bVar5 = *pbVar16;
  *(short *)(param_1 + 0x56) = (short)iVar21;
  if (0x12 < lVar17) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11454,&DAT_01004379);
    uVar11 = 0xb;
    goto LAB_0106ec40;
  }
  bVar6 = param_1[1];
  param_1[0x46] = '\0';
  param_1[0x47] = '\0';
  *(short *)(param_1 + lVar17 * 2 + 0x58) = (short)iVar21;
  uVar11 = *(undefined8 *)(param_1 + 0x20);
  cVar7 = param_1[2];
  *(long *)(param_1 + lVar17 * 8 + 0x90) = lVar20;
  param_1[1] = bVar6 & 0xf9;
  param_1[0x56] = '\0';
  param_1[0x57] = '\0';
  param_1[0x54] = cVar3 + '\x01';
  uVar11 = getAndInitPage(uVar11,uVar14 | (uint)bVar4 << 8 | (uint)bVar5,param_1 + 0x88,param_1,
                          cVar7);
  if ((int)uVar11 != 0) {
LAB_0106ec40:
    param_1[0x46] = '\0';
    param_1[0x47] = '\0';
    return uVar11;
  }
  goto LAB_0106e9a0;
}

