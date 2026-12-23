
ulong sqlite3BtreeIndexMoveto(long param_1,long *param_2,int *param_3)

{
  undefined1 *puVar1;
  byte *pbVar2;
  undefined8 *puVar3;
  uint uVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  ushort uVar8;
  char cVar9;
  undefined4 uVar10;
  undefined2 uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  ulong uVar17;
  long lVar18;
  undefined8 uVar19;
  byte *pbVar20;
  long lVar21;
  undefined1 uVar22;
  undefined1 uVar23;
  int iVar24;
  code *pcVar25;
  int iVar26;
  
  lVar21 = *param_2;
  if (*(ushort *)(lVar21 + 8) < 0xe) {
    uVar8 = *(ushort *)(param_2[1] + 8);
    if (**(byte **)(lVar21 + 0x18) == 0) {
      uVar22 = 1;
      uVar23 = 0xff;
    }
    else {
      if ((**(byte **)(lVar21 + 0x18) >> 1 & 1) != 0) goto LAB_0106eccc;
      uVar22 = 0xff;
      uVar23 = 1;
    }
    *(undefined1 *)((long)param_2 + 0x14) = uVar23;
    *(undefined1 *)((long)param_2 + 0x15) = uVar22;
    if ((uVar8 >> 2 & 1) == 0) {
      pcVar25 = sqlite3VdbeRecordCompare;
      if (((uVar8 & 0x39) == 0) &&
         (pcVar25 = vdbeRecordCompareString, *(long *)(lVar21 + 0x20) != 0)) {
        pcVar25 = sqlite3VdbeRecordCompare;
      }
    }
    else {
      pcVar25 = vdbeRecordCompareInt;
    }
  }
  else {
LAB_0106eccc:
    pcVar25 = sqlite3VdbeRecordCompare;
  }
  *(undefined1 *)((long)param_2 + 0x13) = 0;
  uVar17 = moveToRoot(param_1);
  if ((int)uVar17 == 0x10) {
    uVar17 = 0;
    *param_3 = -1;
  }
  else if ((int)uVar17 == 0) {
LAB_0106ed44:
    lVar21 = *(long *)(param_1 + 0x88);
    iVar16 = 0;
    iVar24 = *(ushort *)(lVar21 + 0x18) - 1;
    iVar26 = iVar24 >> 1;
    *(short *)(param_1 + 0x56) = (short)iVar26;
    do {
      puVar1 = (undefined1 *)(*(long *)(lVar21 + 0x60) + (long)iVar26 * 2);
      pbVar2 = (byte *)(*(long *)(lVar21 + 0x68) +
                       (ulong)(CONCAT11(*puVar1,puVar1[1]) & *(ushort *)(lVar21 + 0x1a)));
      pbVar20 = pbVar2 + 1;
      bVar5 = *pbVar2;
      uVar13 = (uint)bVar5;
      uVar11 = (undefined2)iVar26;
      if (*(byte *)(lVar21 + 0xb) < bVar5) {
        if ((-1 < (char)*pbVar20) &&
           (uVar13 = (bVar5 & 0x7f) << 7 | (int)(char)*pbVar20, uVar13 <= *(ushort *)(lVar21 + 0xe))
           ) {
          pbVar20 = pbVar2 + 2;
          goto LAB_0106eebc;
        }
        (**(code **)(lVar21 + 0x80))
                  (lVar21,(long)pbVar2 - (ulong)*(byte *)(lVar21 + 10),param_1 + 0x30);
        uVar17 = *(ulong *)(param_1 + 0x30);
        uVar13 = (uint)uVar17;
        if ((int)uVar13 < 2) {
LAB_0106efc4:
          uVar10 = 0x11694;
          goto LAB_0106f028;
        }
        uVar4 = *(uint *)(*(long *)(param_1 + 0x20) + 0x38);
        uVar12 = 0;
        if (uVar4 != 0) {
          uVar12 = uVar13 / uVar4;
        }
        if (*(uint *)(*(long *)(param_1 + 0x20) + 0x40) < uVar12) goto LAB_0106efc4;
        lVar18 = sqlite3Malloc(uVar13 + 0x12);
        if (lVar18 == 0) {
          uVar17 = 7;
          goto LAB_0106f090;
        }
        *(undefined2 *)(param_1 + 0x56) = uVar11;
        uVar13 = accessPayload(param_1,0,uVar17 & 0xffffffff,lVar18,0);
        puVar3 = (undefined8 *)(lVar18 + (uVar17 & 0x7fffffff));
        *puVar3 = 0;
        puVar3[1] = 0;
        *(undefined2 *)(puVar3 + 2) = 0;
        *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xfb;
        if (uVar13 != 0) {
          uVar17 = (ulong)uVar13;
          if (sqlite3Config != 0) {
            iVar16 = (*DAT_01118580)(lVar18);
            sqlite3Stat = sqlite3Stat - iVar16;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar18);
          goto LAB_0106f090;
        }
        iVar14 = sqlite3VdbeRecordCompareWithSkip(uVar17 & 0xffffffff,lVar18,param_2,0);
        if (sqlite3Config != 0) {
          iVar15 = (*DAT_01118580)(lVar18);
          sqlite3Stat = sqlite3Stat - iVar15;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar18);
        if (iVar14 < 0) goto LAB_0106ed60;
LAB_0106eec8:
        if (iVar14 == 0) {
          cVar9 = *(char *)((long)param_2 + 0x13);
          *(undefined2 *)(param_1 + 0x56) = uVar11;
          *param_3 = 0;
          if (cVar9 != '\0') {
            uVar10 = 0x116b4;
            goto LAB_0106f028;
          }
          uVar17 = 0;
          goto LAB_0106f090;
        }
        iVar24 = iVar26 + -1;
        if (iVar24 < iVar16) goto LAB_0106eed8;
      }
      else {
LAB_0106eebc:
        iVar14 = (*pcVar25)(uVar13,pbVar20,param_2);
        if (-1 < iVar14) goto LAB_0106eec8;
LAB_0106ed60:
        iVar16 = iVar26 + 1;
        if (iVar24 < iVar16) goto LAB_0106eed8;
      }
      iVar26 = iVar16 + iVar24 >> 1;
    } while( true );
  }
  return uVar17;
LAB_0106eed8:
  if (*(char *)(lVar21 + 8) != '\0') {
    uVar17 = 0;
    *(undefined2 *)(param_1 + 0x56) = uVar11;
    *param_3 = iVar14;
    goto LAB_0106f090;
  }
  if (iVar16 < (int)(uint)*(ushort *)(lVar21 + 0x18)) {
    puVar1 = (undefined1 *)(*(long *)(lVar21 + 0x60) + (long)iVar16 * 2);
    pbVar20 = (byte *)(*(long *)(lVar21 + 0x50) +
                      (ulong)(CONCAT11(*puVar1,puVar1[1]) & *(ushort *)(lVar21 + 0x1a)));
    uVar13 = (uint)*pbVar20 << 0x18 | (uint)pbVar20[1] << 0x10;
    bVar5 = pbVar20[2];
    pbVar20 = pbVar20 + 3;
  }
  else {
    lVar21 = *(long *)(lVar21 + 0x50) + (ulong)*(byte *)(lVar21 + 9);
    uVar13 = (uint)*(byte *)(lVar21 + 8) << 0x18 | (uint)*(byte *)(lVar21 + 9) << 0x10;
    bVar5 = *(byte *)(lVar21 + 10);
    pbVar20 = (byte *)(lVar21 + 0xb);
  }
  cVar9 = *(char *)(param_1 + 0x54);
  lVar21 = (long)cVar9;
  bVar6 = *pbVar20;
  *(short *)(param_1 + 0x56) = (short)iVar16;
  if (0x12 < lVar21) {
    uVar10 = 0x11454;
LAB_0106f028:
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,&DAT_01004379);
    uVar17 = 0xb;
    goto LAB_0106f090;
  }
  bVar7 = *(byte *)(param_1 + 1);
  *(undefined2 *)(param_1 + 0x46) = 0;
  *(short *)(param_1 + 0x58 + lVar21 * 2) = (short)iVar16;
  uVar19 = *(undefined8 *)(param_1 + 0x20);
  uVar22 = *(undefined1 *)(param_1 + 2);
  *(undefined8 *)(param_1 + 0x90 + lVar21 * 8) = *(undefined8 *)(param_1 + 0x88);
  *(byte *)(param_1 + 1) = bVar7 & 0xf9;
  *(undefined2 *)(param_1 + 0x56) = 0;
  *(char *)(param_1 + 0x54) = cVar9 + '\x01';
  uVar17 = getAndInitPage(uVar19,uVar13 | (uint)bVar5 << 8 | (uint)bVar6,param_1 + 0x88,param_1,
                          uVar22);
  if ((int)uVar17 != 0) {
LAB_0106f090:
    *(undefined2 *)(param_1 + 0x46) = 0;
    return uVar17;
  }
  goto LAB_0106ed44;
}

