
undefined8 freeSpace(long param_1,ulong param_2,ulong param_3)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  ulong uVar3;
  long lVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  ulong uVar8;
  uint uVar9;
  uint uVar10;
  ulong uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  long lVar15;
  undefined1 uVar16;
  undefined1 uVar17;
  
  lVar15 = *(long *)(param_1 + 0x50);
  uVar9 = (uint)param_2;
  uVar12 = uVar9 & 0xffff;
  uVar5 = (uint)param_3 & 0xffff;
  lVar4 = lVar15 + (ulong)*(byte *)(param_1 + 9);
  uVar10 = uVar5 + uVar12;
  uVar3 = (ulong)*(byte *)(param_1 + 9) + 1;
  if ((*(char *)(lVar4 + 2) == '\0') && (*(char *)(lVar15 + uVar3) == '\0')) {
    uVar17 = 0;
    uVar16 = 0;
    uVar11 = uVar3;
LAB_01078c6c:
    uVar9 = (uint)(*(ushort *)(lVar4 + 5) >> 8) | (*(ushort *)(lVar4 + 5) & 0xff00ff) << 8;
    if (uVar9 < uVar12) {
      *(ushort *)(lVar15 + uVar11) =
           (ushort)(param_2 >> 8) & 0xff | (ushort)(((uint)param_2 & 0xff00ff) << 8);
LAB_01078c8c:
      if ((*(ushort *)(*(long *)(param_1 + 0x48) + 0x28) & 0xc) != 0) {
        fastMemset((____u8)(lVar15 + (param_2 & 0xffff)),0,param_3 & 0xffff);
      }
      puVar1 = (undefined1 *)(lVar15 + (param_2 & 0xffff));
      *puVar1 = uVar16;
      puVar1[1] = uVar17;
      puVar1[2] = (char)(param_3 >> 8);
      puVar1[3] = (char)param_3;
      *(uint *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) + uVar5;
      return 0;
    }
    if (uVar9 == uVar12) {
      if ((uint)uVar3 == (uint)uVar11) {
        *(char *)(lVar4 + 6) = (char)uVar10;
        *(undefined1 *)(lVar15 + uVar3) = uVar16;
        ((undefined1 *)(lVar15 + uVar3))[1] = uVar17;
        *(char *)(lVar4 + 5) = (char)(uVar10 >> 8);
        goto LAB_01078c8c;
      }
      uVar10 = 0x10738;
    }
    else {
      uVar10 = 0x10737;
    }
  }
  else {
    uVar8 = uVar3;
    do {
      uVar11 = uVar8;
      uVar14 = (uint)uVar11;
      puVar1 = (undefined1 *)(lVar15 + uVar11);
      uVar16 = *puVar1;
      uVar17 = puVar1[1];
      uVar7 = (uint)CONCAT11(uVar16,uVar17);
      if ((uVar9 & 0xffff) <= uVar7) goto LAB_01078b48;
      uVar8 = (ulong)uVar7;
    } while (uVar14 + 4 <= uVar7);
    if (uVar7 != 0) {
      uVar10 = 0x10708;
      goto LAB_01078c3c;
    }
LAB_01078b48:
    uVar6 = *(uint *)(*(long *)(param_1 + 0x48) + 0x38);
    if (uVar6 - 4 < uVar7) {
      uVar10 = 5;
    }
    else {
      uVar13 = 0;
      if ((uVar7 == 0) || (uVar10 + 3 < uVar7)) {
LAB_01078bc4:
        if (((uint)uVar3 < uVar14) &&
           (uVar9 = uVar14 + ((uint)(*(ushort *)(puVar1 + 2) >> 8) |
                             (*(ushort *)(puVar1 + 2) & 0xff00ff) << 8), uVar12 <= uVar9 + 3)) {
          if (uVar12 < uVar9) {
            uVar10 = 0x21;
            goto LAB_01078c14;
          }
          uVar13 = uVar13 + (uVar12 - uVar9);
          param_3 = (ulong)(uVar10 - uVar14);
          param_2 = uVar11;
        }
        if ((uVar13 & 0xff) <= (uint)*(byte *)(lVar4 + 7)) {
          *(byte *)(lVar4 + 7) = *(byte *)(lVar4 + 7) - (char)uVar13;
          uVar12 = (uint)param_2 & 0xffff;
          goto LAB_01078c6c;
        }
        uVar10 = 0x27;
      }
      else {
        uVar13 = uVar7 - uVar10;
        if (uVar7 < uVar10) {
          uVar10 = 0x11;
        }
        else {
          puVar2 = (undefined1 *)(lVar15 + (ulong)uVar7);
          uVar10 = uVar7 + ((uint)(*(ushort *)(puVar2 + 2) >> 8) |
                           (*(ushort *)(puVar2 + 2) & 0xff00ff) << 8);
          if (uVar10 <= uVar6) {
            uVar16 = *puVar2;
            uVar17 = puVar2[1];
            param_3 = (ulong)(uVar10 - uVar9);
            goto LAB_01078bc4;
          }
          uVar10 = 0x14;
        }
      }
    }
LAB_01078c14:
    uVar10 = uVar10 | 0x10708;
  }
LAB_01078c3c:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,&DAT_01004379);
  return 0xb;
}

