
undefined8 freeSpace(long param_1,uint param_2,uint param_3)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  char cVar3;
  char cVar4;
  long lVar5;
  uint uVar6;
  uint uVar7;
  ulong uVar8;
  uint *puVar9;
  uint uVar10;
  uint uVar11;
  undefined8 uVar12;
  ushort uVar13;
  byte *pbVar14;
  uint uVar15;
  uint uVar16;
  ulong uVar17;
  byte bVar18;
  ulong uVar19;
  byte bVar20;
  uint uVar21;
  
  uVar19 = (ulong)param_3;
  uVar17 = (ulong)(param_2 & 0xffff);
  uVar21 = param_2 & 0xffff;
  uVar16 = uVar21 + (param_3 & 0xffff);
  lVar5 = *(long *)(param_1 + 0x50);
  uVar10 = (uint)*(byte *)(param_1 + 9);
  uVar11 = uVar10 + 1;
  cVar3 = *(char *)(lVar5 + 1 + (ulong)uVar11);
  cVar4 = *(char *)(lVar5 + (ulong)uVar11);
  if (cVar3 == '\0' && cVar4 == '\0') {
    uVar6 = 0;
  }
  else {
    while( true ) {
      uVar13 = CONCAT11(cVar4,cVar3);
      uVar6 = (uint)uVar13;
      uVar15 = uVar16;
      if ((ushort)param_2 <= uVar13) break;
      if (uVar6 <= uVar11 + 3) {
        if (uVar13 == 0) goto LAB_0042ad51;
        uVar12 = 0x10708;
        goto LAB_0042adc6;
      }
      cVar4 = *(char *)(lVar5 + (ulong)uVar6);
      cVar3 = *(char *)(lVar5 + 1 + (ulong)uVar6);
      uVar11 = uVar6;
    }
    uVar7 = *(uint *)(*(long *)(param_1 + 0x48) + 0x38);
    if (uVar7 - 4 < uVar6) {
      uVar12 = 0x1070d;
      goto LAB_0042adc6;
    }
    if (uVar13 == 0) {
LAB_0042ad51:
      if (uVar10 + 1 < uVar11) {
        bVar18 = 0;
        uVar6 = 0;
LAB_0042ad66:
        uVar7 = CONCAT11(*(undefined1 *)(lVar5 + 2 + (ulong)uVar11),
                         *(undefined1 *)(lVar5 + 3 + (ulong)uVar11)) + uVar11;
        uVar16 = uVar15;
        if (uVar21 <= uVar7 + 3) {
          if (uVar21 < uVar7) {
            uVar12 = 0x10729;
            goto LAB_0042adc6;
          }
          uVar17 = (ulong)uVar11;
          bVar18 = ((char)param_2 + bVar18) - (char)uVar7;
          uVar19 = (ulong)(uVar15 - uVar11);
        }
LAB_0042ada2:
        pbVar14 = (byte *)(lVar5 + 7 + (ulong)uVar10);
        bVar20 = *pbVar14 - bVar18;
        if (*pbVar14 < bVar18) {
          uVar12 = 0x1072f;
          goto LAB_0042adc6;
        }
      }
      else {
        uVar6 = 0;
        pbVar14 = (byte *)(lVar5 + 7 + (ulong)uVar10);
        bVar20 = *pbVar14;
      }
    }
    else {
      if (uVar6 <= uVar16 + 3) {
        if (uVar6 < uVar16) {
          uVar12 = 0x10719;
          goto LAB_0042adc6;
        }
        uVar8 = (ulong)uVar6;
        uVar15 = CONCAT11(*(undefined1 *)(lVar5 + 2 + uVar8),*(undefined1 *)(lVar5 + 3 + uVar8)) +
                 uVar6;
        if (uVar7 < uVar15) {
          uVar12 = 0x1071c;
          goto LAB_0042adc6;
        }
        bVar18 = cVar3 - (char)uVar16;
        uVar19 = (ulong)(uVar15 - param_2);
        uVar6 = (uint)CONCAT11(*(undefined1 *)(lVar5 + uVar8),*(undefined1 *)(lVar5 + 1 + uVar8));
        uVar16 = uVar15;
        if (uVar10 + 1 < uVar11) goto LAB_0042ad66;
        goto LAB_0042ada2;
      }
      if (uVar10 + 1 < uVar11) {
        bVar18 = 0;
        goto LAB_0042ad66;
      }
      pbVar14 = (byte *)(lVar5 + 7 + (ulong)uVar10);
      bVar20 = *pbVar14;
    }
    *pbVar14 = bVar20;
  }
  uVar8 = (ulong)uVar10;
  puVar1 = (undefined1 *)(lVar5 + 5 + uVar8);
  puVar2 = (undefined1 *)(lVar5 + 6 + uVar8);
  uVar13 = CONCAT11(*puVar1,*puVar2);
  bVar18 = (byte)(uVar6 >> 8);
  if (uVar13 < (ushort)uVar17) {
    *(char *)(lVar5 + (ulong)uVar11) = (char)(uVar17 >> 8);
    *(char *)(lVar5 + 1 + (ulong)uVar11) = (char)uVar17;
    bVar20 = *(byte *)(*(long *)(param_1 + 0x48) + 0x28);
joined_r0x0042ad0d:
    puVar9 = (uint *)(lVar5 + uVar17);
    if ((bVar20 & 0xc) != 0) {
      puVar9 = memset((void *)(lVar5 + uVar17),0,uVar19 & 0xffff);
    }
    *puVar9 = ((((uint)uVar19 & 0xff) << 8 | (uint)uVar19 >> 8 & 0xff) << 8 | uVar6 & 0xff) << 8 |
              (uint)bVar18;
    *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) + (param_3 & 0xffff);
    return 0;
  }
  if ((ushort)uVar17 < uVar13) {
    uVar12 = 0x10737;
  }
  else {
    if (uVar11 == uVar10 + 1) {
      *(char *)(lVar5 + 2 + uVar8) = (char)uVar6;
      *(byte *)(lVar5 + 1 + uVar8) = bVar18;
      *puVar1 = (char)(uVar16 >> 8);
      *puVar2 = (char)uVar16;
      bVar20 = *(byte *)(*(long *)(param_1 + 0x48) + 0x28);
      goto joined_r0x0042ad0d;
    }
    uVar12 = 0x10738;
  }
LAB_0042adc6:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar12,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

