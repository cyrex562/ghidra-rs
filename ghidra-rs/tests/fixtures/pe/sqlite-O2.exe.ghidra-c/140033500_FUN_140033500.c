
undefined8 FUN_140033500(longlong *param_1,char param_2)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  longlong lVar4;
  uint uVar5;
  undefined8 uVar6;
  ushort *puVar7;
  uint *puVar8;
  uint *puVar9;
  ushort *puVar10;
  int iVar11;
  uint uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ushort *puVar15;
  
  if ((param_2 != '\x01') && (*(char *)((longlong)param_1 + 10) != '\x01')) {
    uVar6 = FUN_14000d550(param_1);
    if ((int)uVar6 != 0) {
      return 7;
    }
    if (1 < (longlong)*(int *)((longlong)param_1 + 0xc)) {
      puVar15 = (ushort *)param_1[2];
      puVar7 = (ushort *)
               (((longlong)*(int *)((longlong)param_1 + 0xc) & 0xfffffffffffffffeU) +
               (longlong)puVar15);
      do {
        *puVar15 = *puVar15 << 8 | *puVar15 >> 8;
        puVar15 = puVar15 + 1;
      } while (puVar15 < puVar7);
    }
    *(char *)((longlong)param_1 + 10) = param_2;
    return 0;
  }
  iVar11 = *(int *)((longlong)param_1 + 0xc);
  uVar14 = (ulonglong)iVar11;
  if (param_2 == '\x01') {
    uVar14 = uVar14 & 0xfffffffffffffffe;
    iVar11 = (int)uVar14;
    *(int *)((longlong)param_1 + 0xc) = iVar11;
    uVar13 = uVar14 * 2 + 1;
  }
  else {
    uVar13 = uVar14 * 2 + 2;
  }
  puVar15 = (ushort *)param_1[2];
  if (param_1[5] == 0) {
    puVar8 = (uint *)FUN_140002c10(uVar13);
  }
  else {
    puVar8 = (uint *)FUN_14001cfd0(param_1[5],uVar13);
  }
  if (puVar8 == (uint *)0x0) {
    return 7;
  }
  puVar7 = (ushort *)(uVar14 + (longlong)puVar15);
  if (*(char *)((longlong)param_1 + 10) == '\x01') {
    puVar9 = puVar8;
    if (param_2 == '\x02') {
      if (0 < iVar11) {
        do {
          bVar1 = (byte)*puVar15;
          puVar15 = (ushort *)((longlong)puVar15 + 1);
          uVar5 = (uint)bVar1;
          if (bVar1 < 0xc0) {
LAB_140033750:
            *(ushort *)puVar9 = (ushort)uVar5;
            puVar9 = (uint *)((longlong)puVar9 + 2);
          }
          else {
            uVar12 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar1 + 4];
            for (; puVar15 != puVar7; puVar15 = (ushort *)((longlong)puVar15 + 1)) {
              if (((byte)*puVar15 & 0xffffffc0) != 0x80) goto LAB_1400337c1;
              uVar12 = (byte)*puVar15 & 0x3f | uVar12 << 6;
            }
            puVar15 = puVar7;
LAB_1400337c1:
            uVar5 = 0xfffd;
            if (((((uVar12 & 0xfffffffe) == 0xfffe) || (uVar12 < 0x80)) ||
                ((uVar12 & 0xfffff800) == 0xd800)) || (uVar5 = uVar12, uVar12 < 0x10000))
            goto LAB_140033750;
            *(byte *)puVar9 = (byte)(uVar12 - 0x10000 >> 10) & 0xc0 | (byte)(uVar12 >> 10) & 0x3f;
            *(byte *)((longlong)puVar9 + 1) = (byte)(uVar12 - 0x10000 >> 0x12) & 3 | 0xd8;
            *(byte *)((longlong)puVar9 + 2) = (byte)uVar12;
            *(byte *)((longlong)puVar9 + 3) = (byte)(uVar12 >> 8) & 3 | 0xdc;
            puVar9 = puVar9 + 1;
          }
        } while (puVar15 < puVar7);
      }
    }
    else if (0 < iVar11) {
      do {
        while( true ) {
          bVar1 = (byte)*puVar15;
          puVar15 = (ushort *)((longlong)puVar15 + 1);
          uVar5 = (uint)bVar1;
          if (0xbf < bVar1) break;
LAB_1400339c0:
          *(ushort *)puVar9 = (ushort)uVar5 << 8 | (ushort)uVar5 >> 8;
          puVar9 = (uint *)((longlong)puVar9 + 2);
          if (puVar7 <= puVar15) goto LAB_140033ad3;
        }
        uVar12 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar1 + 4];
        for (; puVar15 != puVar7; puVar15 = (ushort *)((longlong)puVar15 + 1)) {
          if (((byte)*puVar15 & 0xffffffc0) != 0x80) goto LAB_140033a31;
          uVar12 = (byte)*puVar15 & 0x3f | uVar12 << 6;
        }
        puVar15 = puVar7;
LAB_140033a31:
        uVar5 = 0xfffd;
        if ((((uVar12 & 0xfffffffe) == 0xfffe) || (uVar12 < 0x80)) ||
           (((uVar12 & 0xfffff800) == 0xd800 || (uVar5 = uVar12, uVar12 < 0x10000))))
        goto LAB_1400339c0;
        *(byte *)puVar9 = (byte)(uVar12 - 0x10000 >> 0x12) & 3 | 0xd8;
        *(byte *)((longlong)puVar9 + 1) =
             (byte)(uVar12 - 0x10000 >> 10) & 0xc0 | (byte)(uVar12 >> 10) & 0x3f;
        *(byte *)((longlong)puVar9 + 2) = (byte)(uVar12 >> 8) & 3 | 0xdc;
        *(byte *)((longlong)puVar9 + 3) = (byte)uVar12;
        puVar9 = puVar9 + 1;
      } while (puVar15 < puVar7);
    }
LAB_140033ad3:
    *(int *)((longlong)param_1 + 0xc) = (int)puVar9 - (int)puVar8;
    *(byte *)puVar9 = 0;
    puVar9 = (uint *)((longlong)puVar9 + 1);
  }
  else {
    puVar9 = puVar8;
    if (*(char *)((longlong)param_1 + 10) == '\x02') {
      if (0 < iVar11) {
        do {
          bVar1 = (byte)*puVar15;
          puVar10 = puVar15 + 1;
          bVar2 = *(byte *)((longlong)puVar15 + 1);
          uVar3 = *puVar15;
          if (((bVar2 & 0xf8) == 0xd8) && (puVar10 < puVar7)) {
            puVar10 = puVar15 + 2;
            iVar11 = (uVar3 & 0x3c0) * 0x400;
            *puVar9 = ((uint)(byte)puVar15[1] << 0x18 |
                      (((*(byte *)((longlong)puVar15 + 3) & 3) << 8 | (uint)(byte)puVar15[1] |
                       (uint)bVar1 << 10) & 0x3fc0) << 10 |
                      ((uint)bVar1 << 10 & 0xf000) + iVar11 + 0x10000 >> 4 & 0xffff |
                      iVar11 + 0x10000U >> 0x12) & 0x3f3f3fff | 0x808080f0;
            puVar9 = puVar9 + 1;
          }
          else if (uVar3 < 0x80) {
            *(byte *)puVar9 = bVar1;
            puVar9 = (uint *)((longlong)puVar9 + 1);
          }
          else if (bVar2 < 8) {
            *(byte *)puVar9 = (byte)(uVar3 >> 6) | 0xc0;
            *(byte *)((longlong)puVar9 + 1) = bVar1 & 0x3f | 0x80;
            puVar9 = (uint *)((longlong)puVar9 + 2);
          }
          else {
            *(byte *)puVar9 = bVar2 >> 4 | 0xe0;
            *(byte *)((longlong)puVar9 + 1) = (byte)(uVar3 >> 6) & 0x3f | 0x80;
            *(byte *)((longlong)puVar9 + 2) = bVar1 & 0x3f | 0x80;
            puVar9 = (uint *)((longlong)puVar9 + 3);
          }
          puVar15 = puVar10;
        } while (puVar10 < puVar7);
      }
    }
    else if (0 < iVar11) {
      do {
        bVar1 = (byte)*puVar15;
        puVar10 = puVar15 + 1;
        bVar2 = *(byte *)((longlong)puVar15 + 1);
        uVar3 = CONCAT11(bVar1,bVar2);
        if (((bVar1 & 0xf8) == 0xd8) && (puVar10 < puVar7)) {
          puVar10 = puVar15 + 2;
          iVar11 = (uVar3 & 0x3c0) * 0x400;
          *puVar9 = ((uint)*(byte *)((longlong)puVar15 + 3) << 0x18 |
                    ((((byte)puVar15[1] & 3) << 8 | (uint)*(byte *)((longlong)puVar15 + 3) |
                     (uint)bVar2 << 10) & 0x3fc0) << 10 |
                    ((uint)bVar2 << 10 & 0xf000) + iVar11 + 0x10000 >> 4 & 0xffff |
                    iVar11 + 0x10000U >> 0x12) & 0x3f3f3fff | 0x808080f0;
          puVar9 = puVar9 + 1;
        }
        else if (uVar3 < 0x80) {
          *(byte *)puVar9 = bVar2;
          puVar9 = (uint *)((longlong)puVar9 + 1);
        }
        else if (bVar1 < 8) {
          *(byte *)puVar9 = (byte)(uVar3 >> 6) | 0xc0;
          *(byte *)((longlong)puVar9 + 1) = bVar2 & 0x3f | 0x80;
          puVar9 = (uint *)((longlong)puVar9 + 2);
        }
        else {
          *(byte *)puVar9 = bVar1 >> 4 | 0xe0;
          *(byte *)((longlong)puVar9 + 1) = (byte)(uVar3 >> 6) & 0x3f | 0x80;
          *(byte *)((longlong)puVar9 + 2) = bVar2 & 0x3f | 0x80;
          puVar9 = (uint *)((longlong)puVar9 + 3);
        }
        puVar15 = puVar10;
      } while (puVar10 < puVar7);
    }
    *(int *)((longlong)param_1 + 0xc) = (int)puVar9 - (int)puVar8;
  }
  *(byte *)puVar9 = 0;
  uVar3 = *(ushort *)(param_1 + 1);
  if (((uVar3 & 0x2400) != 0) || ((int)param_1[4] != 0)) {
    FUN_140032b50(param_1);
  }
  *(ushort *)(param_1 + 1) = uVar3 & 0x803d | 0x202;
  *(char *)((longlong)param_1 + 10) = param_2;
  param_1[2] = (longlong)puVar8;
  param_1[3] = (longlong)puVar8;
  lVar4 = param_1[5];
  if ((lVar4 != 0) && (puVar8 < *(uint **)(lVar4 + 0x1f0))) {
    uVar5 = 0x80;
    if (*(uint **)(lVar4 + 0x1e0) <= puVar8) goto LAB_140033b50;
    if (*(uint **)(lVar4 + 0x1e8) <= puVar8) {
      uVar5 = (uint)*(ushort *)(lVar4 + 0x1a6);
      goto LAB_140033b50;
    }
  }
  uVar5 = (*DAT_14011ca60)(puVar8);
LAB_140033b50:
  *(uint *)(param_1 + 4) = uVar5;
  return 0;
}

