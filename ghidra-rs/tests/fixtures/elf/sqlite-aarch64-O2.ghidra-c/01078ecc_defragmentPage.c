
undefined8 defragmentPage(long param_1,int param_2)

{
  uint uVar1;
  long lVar2;
  char *pcVar3;
  long lVar4;
  uint uVar5;
  ushort uVar6;
  ushort uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  undefined8 uVar11;
  ushort *puVar12;
  uint uVar13;
  ulong uVar14;
  long lVar15;
  uint uVar16;
  long lVar17;
  uint uVar18;
  ulong uVar19;
  uint uVar20;
  ulong uVar21;
  ulong uVar22;
  long lVar23;
  int local_64;
  
  lVar4 = *(long *)(param_1 + 0x50);
  uVar22 = (ulong)*(ushort *)(param_1 + 0x12);
  uVar6 = *(ushort *)(param_1 + 0x18);
  uVar19 = (ulong)uVar6;
  lVar2 = lVar4 + (ulong)*(byte *)(param_1 + 9);
  uVar1 = (uint)*(ushort *)(param_1 + 0x12) + (uint)uVar6 * 2;
  uVar14 = (ulong)uVar1;
  uVar5 = *(uint *)(*(long *)(param_1 + 0x48) + 0x38);
  if (param_2 < (int)(uint)*(byte *)(lVar2 + 7)) {
LAB_01078f20:
    local_64 = uVar5 - 4;
    if (uVar6 == 0) {
      uVar20 = uVar5;
    }
    else {
      lVar17 = 0;
      uVar21 = (ulong)uVar5;
      uVar8 = (uint)(*(ushort *)(lVar2 + 5) >> 8) | (*(ushort *)(lVar2 + 5) & 0xff00ff) << 8;
      lVar23 = uVar22 + lVar4 + 1;
      lVar15 = lVar4;
      do {
        uVar9 = (uint)(*(ushort *)(lVar23 + -1) >> 8) | (*(ushort *)(lVar23 + -1) & 0xff00ff) << 8;
        if (uVar9 < uVar8 || local_64 < (int)uVar9) {
          uVar11 = 0x10615;
          goto LAB_0107915c;
        }
        uVar22 = (**(code **)(param_1 + 0x78))(param_1,lVar15 + (ulong)uVar9);
        uVar13 = (uint)uVar22 & 0xffff;
        uVar20 = (int)uVar21 - uVar13;
        uVar21 = (ulong)uVar20;
        if ((int)uVar20 < (int)uVar8 || (int)uVar5 < (int)(uVar9 + uVar13)) {
          uVar11 = 0x1061b;
          goto LAB_0107915c;
        }
        *(ushort *)(lVar23 + -1) = (ushort)(uVar20 >> 8) & 0xff | (ushort)((uVar20 & 0xff00ff) << 8)
        ;
        if (lVar17 == 0) {
          if (uVar20 != uVar9) {
            lVar15 = *(long *)(**(long **)(param_1 + 0x48) + 0x110);
            memcpyFast((____u8)(lVar15 + (ulong)uVar8),(____const_u8)(lVar4 + (ulong)uVar8),
                       (long)(int)(uVar5 - uVar8));
            lVar17 = lVar15;
            goto LAB_01078f80;
          }
          lVar17 = 0;
        }
        else {
LAB_01078f80:
          memcpyFast((____u8)(lVar4 + uVar21),(____const_u8)(lVar15 + (ulong)uVar9),uVar22 & 0xffff)
          ;
        }
        uVar19 = uVar19 - 1;
        lVar23 = lVar23 + 2;
      } while (uVar19 != 0);
    }
    *(undefined1 *)(lVar2 + 7) = 0;
  }
  else {
    uVar8 = (uint)(*(ushort *)(lVar2 + 1) >> 8) | (*(ushort *)(lVar2 + 1) & 0xff00ff) << 8;
    if ((int)(uVar5 - 4) < (int)uVar8) {
      uVar11 = 0x105e4;
      goto LAB_0107915c;
    }
    if (uVar8 == 0) goto LAB_01078f20;
    uVar7 = *(ushort *)(lVar4 + (ulong)uVar8);
    uVar9 = (uint)(uVar7 >> 8) | (uVar7 & 0xff00ff) << 8;
    if (uVar5 - 4 < uVar9) {
      uVar11 = 0x105e7;
      goto LAB_0107915c;
    }
    if ((uVar9 != 0) &&
       ((pcVar3 = (char *)(lVar4 + (ulong)uVar9), *pcVar3 != '\0' || (pcVar3[1] != '\0'))))
    goto LAB_01078f20;
    uVar13 = (uint)(*(ushort *)(lVar2 + 5) >> 8) | (*(ushort *)(lVar2 + 5) & 0xff00ff) << 8;
    if (uVar8 < uVar13 || uVar8 - uVar13 == 0) {
      uVar11 = 0x105ef;
      goto LAB_0107915c;
    }
    uVar6 = ((ushort *)(lVar4 + (ulong)uVar8))[1];
    uVar18 = (uint)(uVar6 >> 8) | (uVar6 & 0xff00ff) << 8;
    uVar20 = uVar18 + uVar8;
    if (uVar9 == 0) {
      if ((int)uVar5 < (int)uVar20) {
        uVar11 = 0x105f8;
        goto LAB_0107915c;
      }
      uVar16 = 0;
    }
    else {
      if (uVar9 < uVar20) {
        uVar11 = 0x105f2;
        goto LAB_0107915c;
      }
      uVar6 = *(ushort *)(lVar4 + (ulong)uVar9 + 2);
      uVar16 = (uint)(uVar6 >> 8) | (uVar6 & 0xff00ff) << 8;
      if ((int)uVar5 < (int)(uVar16 + uVar9)) {
        uVar11 = 0x105f4;
        goto LAB_0107915c;
      }
      memmoveFast((____u8)(lVar4 + (ulong)(uVar16 + uVar20)),(____u8)(lVar4 + (ulong)uVar20),
                  (long)(int)(uVar9 - uVar20));
      uVar18 = uVar16 + uVar18;
    }
    uVar20 = uVar18 + uVar13;
    memmoveFast((____u8)(lVar4 + (ulong)uVar20),(____u8)(lVar4 + (ulong)uVar13),
                (long)(int)(uVar8 - uVar13));
    if (uVar22 < uVar14) {
      puVar12 = (ushort *)(lVar4 + uVar22);
      do {
        uVar5 = (uint)(*puVar12 >> 8) | (*puVar12 & 0xff00ff) << 8;
        uVar13 = uVar18;
        if ((uVar5 < uVar8) || (uVar13 = uVar16, uVar5 < uVar9)) {
          *puVar12 = (ushort)(uVar5 + uVar13 >> 8) & 0xff |
                     (ushort)((uVar5 + uVar13 & 0xff00ff) << 8);
        }
        puVar12 = puVar12 + 1;
      } while (puVar12 < (ushort *)(lVar4 + uVar14));
    }
  }
  iVar10 = uVar20 - uVar1;
  if (iVar10 + (uint)*(byte *)(lVar2 + 7) == *(int *)(param_1 + 0x14)) {
    *(undefined2 *)(lVar2 + 1) = 0;
    *(ushort *)(lVar2 + 5) = (ushort)(uVar20 >> 8) & 0xff | (ushort)((uVar20 & 0xff00ff) << 8);
    fastMemset((____u8)(lVar4 + uVar14),0,(long)iVar10);
    return 0;
  }
  uVar11 = 0x1062e;
LAB_0107915c:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar11,&DAT_01004379);
  return 0xb;
}

