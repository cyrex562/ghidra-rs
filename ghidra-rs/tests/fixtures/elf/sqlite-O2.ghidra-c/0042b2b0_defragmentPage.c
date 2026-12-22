
undefined8 defragmentPage(long param_1,int param_2)

{
  byte *pbVar1;
  ushort uVar2;
  long lVar3;
  char cVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  long lVar8;
  undefined8 uVar9;
  uint uVar10;
  ushort *puVar11;
  ushort uVar12;
  uint uVar13;
  ushort *puVar14;
  ulong uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  long local_90;
  
  uVar12 = *(ushort *)(param_1 + 0x12);
  uVar2 = *(ushort *)(param_1 + 0x18);
  lVar3 = *(long *)(param_1 + 0x50);
  uVar15 = (ulong)*(byte *)(param_1 + 9);
  iVar5 = (uint)uVar12 + (uint)uVar2 * 2;
  pbVar1 = (byte *)(lVar3 + 7 + uVar15);
  uVar18 = *(uint *)(*(long *)(param_1 + 0x48) + 0x38);
  if (param_2 < (int)(uint)*pbVar1) {
LAB_0042b350:
    if (uVar2 != 0) {
      puVar14 = (ushort *)((ulong)uVar12 + lVar3);
      lVar8 = 0;
      puVar11 = puVar14 + (ulong)(uVar2 - 1) + 1;
      uVar16 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 5 + uVar15),
                              *(undefined1 *)(lVar3 + 6 + uVar15));
      uVar13 = uVar18;
      local_90 = lVar3;
      do {
        uVar12 = *puVar14 << 8 | *puVar14 >> 8;
        if ((uVar12 < uVar16) || (uVar10 = (uint)uVar12, (int)(uVar18 - 4) < (int)uVar10)) {
          uVar9 = 0x10615;
          goto LAB_0042b4ac;
        }
        uVar6 = (**(code **)(param_1 + 0x78))(param_1);
        uVar13 = uVar13 - (uVar6 & 0xffff);
        if (((int)uVar13 < (int)uVar16) || ((int)uVar18 < (int)((uVar6 & 0xffff) + uVar10))) {
          uVar9 = 0x1061b;
          goto LAB_0042b4ac;
        }
        *(char *)((long)puVar14 + 1) = (char)uVar13;
        *(char *)puVar14 = (char)(uVar13 >> 8);
        if (lVar8 == 0) {
          if (uVar10 != uVar13) {
            lVar8 = *(long *)(**(long **)(param_1 + 0x48) + 0x110);
            memcpy((void *)(lVar8 + (int)uVar16),(void *)(lVar3 + (int)uVar16),
                   (long)(int)(uVar18 - uVar16));
            local_90 = lVar8;
            goto LAB_0042b3c8;
          }
        }
        else {
LAB_0042b3c8:
          memcpy((void *)((int)uVar13 + lVar3),(void *)(local_90 + (ulong)uVar12),
                 (ulong)uVar6 & 0xffff);
        }
        puVar14 = puVar14 + 1;
      } while (puVar11 != puVar14);
      uVar18 = uVar13;
    }
    *pbVar1 = 0;
    uVar13 = uVar18;
  }
  else {
    uVar13 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 1 + uVar15),*(undefined1 *)(lVar3 + 2 + uVar15))
    ;
    if ((int)(uVar18 - 3) <= (int)uVar13) {
      uVar9 = 0x105e4;
      goto LAB_0042b4ac;
    }
    if (uVar13 == 0) goto LAB_0042b350;
    lVar8 = (long)(int)uVar13;
    uVar16 = (uint)CONCAT11(*(undefined1 *)(lVar3 + lVar8),*(undefined1 *)(lVar3 + 1 + lVar8));
    if ((int)(uVar18 - 3) <= (int)uVar16) {
      uVar9 = 0x105e7;
      goto LAB_0042b4ac;
    }
    if ((uVar16 != 0) &&
       ((*(char *)(lVar3 + (int)uVar16) != '\0' ||
        (*(char *)(lVar3 + 1 + (long)(int)uVar16) != '\0')))) goto LAB_0042b350;
    uVar10 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 5 + uVar15),*(undefined1 *)(lVar3 + 6 + uVar15))
    ;
    if (uVar13 <= uVar10) {
      uVar9 = 0x105ef;
      goto LAB_0042b4ac;
    }
    uVar17 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 2 + lVar8),*(undefined1 *)(lVar3 + 3 + lVar8));
    uVar6 = uVar13 + uVar17;
    if (uVar16 == 0) {
      uVar7 = 0;
      if ((int)uVar18 < (int)uVar6) {
        uVar9 = 0x105f8;
        goto LAB_0042b4ac;
      }
    }
    else {
      if (uVar16 < uVar6) {
        uVar9 = 0x105f2;
        goto LAB_0042b4ac;
      }
      uVar7 = (uint)CONCAT11(*(undefined1 *)(lVar3 + 2 + (long)(int)uVar16),
                             *(undefined1 *)(lVar3 + 3 + (long)(int)uVar16));
      if ((int)uVar18 < (int)(uVar16 + uVar7)) {
        uVar9 = 0x105f4;
        goto LAB_0042b4ac;
      }
      memmove((void *)((int)(uVar7 + uVar6) + lVar3),(void *)((int)uVar6 + lVar3),
              (long)(int)(uVar16 - uVar6));
      uVar17 = uVar17 + uVar7;
    }
    uVar18 = uVar17 + uVar10;
    memmove((void *)((int)uVar18 + lVar3),(void *)((int)uVar10 + lVar3),(long)(int)(uVar13 - uVar10)
           );
    for (puVar11 = (ushort *)((ulong)uVar12 + lVar3); puVar11 < (ushort *)(iVar5 + lVar3);
        puVar11 = puVar11 + 1) {
      uVar12 = *puVar11;
      uVar10 = (uint)(ushort)(uVar12 << 8 | uVar12 >> 8);
      cVar4 = (char)(uVar12 >> 8);
      if (uVar10 < uVar13) {
        *(char *)puVar11 = (char)(uVar10 + uVar17 >> 8);
        *(char *)((long)puVar11 + 1) = cVar4 + (char)uVar17;
      }
      else if (uVar10 < uVar16) {
        *(char *)puVar11 = (char)(uVar10 + uVar7 >> 8);
        *(char *)((long)puVar11 + 1) = cVar4 + (char)uVar7;
      }
    }
    uVar13 = *pbVar1 + uVar18;
  }
  uVar9 = 0x1062e;
  if (uVar13 - iVar5 == *(int *)(param_1 + 0x14)) {
    *(char *)(lVar3 + 5 + uVar15) = (char)(uVar18 >> 8);
    *(undefined2 *)(lVar3 + 1 + uVar15) = 0;
    *(char *)(lVar3 + 6 + uVar15) = (char)uVar18;
    memset((void *)(lVar3 + iVar5),0,(long)(int)(uVar18 - iVar5));
    return 0;
  }
LAB_0042b4ac:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar9,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

