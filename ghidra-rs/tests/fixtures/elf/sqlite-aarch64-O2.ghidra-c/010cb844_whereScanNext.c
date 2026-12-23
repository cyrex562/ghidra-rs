
long * whereScanNext(undefined8 *param_1)

{
  uint uVar1;
  undefined4 uVar2;
  int iVar3;
  byte bVar4;
  short sVar5;
  int iVar6;
  undefined8 *puVar7;
  long lVar8;
  long lVar9;
  uint uVar10;
  ulong uVar11;
  byte *pbVar12;
  byte *pbVar13;
  char *pcVar14;
  ulong uVar15;
  long *plVar16;
  long *plVar17;
  int iVar18;
  undefined8 *puVar19;
  
  iVar18 = *(int *)(param_1 + 5);
  puVar19 = (undefined8 *)param_1[1];
  uVar11 = (ulong)*(byte *)((long)param_1 + 0x22);
  do {
    sVar5 = *(short *)((long)param_1 + (uVar11 - 1) * 2 + 0x58);
    iVar3 = *(int *)((long)param_1 + (uVar11 - 1) * 4 + 0x2c);
    do {
      if (iVar18 < *(int *)((long)puVar19 + 0x14)) {
        plVar16 = (long *)(puVar19[4] + (long)iVar18 * 0x38);
LAB_010cb8d4:
        if ((*(int *)((long)plVar16 + 0x1c) == iVar3) &&
           (iVar6 = (int)sVar5, (int)plVar16[4] == iVar6)) {
          if (iVar6 == -2) {
            for (lVar8 = *(long *)(*plVar16 + 0x10); lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x10)) {
              while( true ) {
                if ((*(uint *)(lVar8 + 4) & 0x41000) == 0) goto LAB_010cb930;
                if ((*(uint *)(lVar8 + 4) >> 0x12 & 1) == 0) break;
                lVar8 = *(long *)(*(long *)(lVar8 + 0x20) + 8);
                if (lVar8 == 0) goto LAB_010cb930;
              }
            }
LAB_010cb930:
            for (lVar9 = param_1[3]; lVar9 != 0; lVar9 = *(long *)(lVar9 + 0x10)) {
              while( true ) {
                if ((*(uint *)(lVar9 + 4) & 0x41000) == 0) goto LAB_010cb968;
                if ((*(uint *)(lVar9 + 4) >> 0x12 & 1) == 0) break;
                lVar9 = *(long *)(*(long *)(lVar9 + 0x20) + 8);
                if (lVar9 == 0) goto LAB_010cb968;
              }
            }
LAB_010cb968:
            iVar6 = sqlite3ExprCompare(0,lVar8,lVar9,iVar3);
            if (iVar6 != 0) goto LAB_010cb8c0;
          }
          if ((1 < *(byte *)((long)param_1 + 0x22)) && ((*(byte *)(*plVar16 + 4) & 1) != 0))
          goto LAB_010cb8c0;
          uVar10 = (uint)*(ushort *)((long)plVar16 + 0x14);
          if ((*(ushort *)((long)plVar16 + 0x14) >> 0xb & 1) != 0) {
            bVar4 = *(byte *)((long)param_1 + 0x21);
            uVar11 = (ulong)bVar4;
            if (bVar4 < 0xb) {
              for (pcVar14 = *(char **)(*plVar16 + 0x18); pcVar14 != (char *)0x0;
                  pcVar14 = *(char **)pcVar14) {
                uVar1 = *(uint *)(pcVar14 + 4);
                if ((uVar1 & 0x41000) == 0) {
                  if (((uVar1 >> 3 & 1) == 0) && (*pcVar14 == -0x5a)) {
                    if (bVar4 == 0) {
                      uVar15 = 0;
                      goto LAB_010cba38;
                    }
                    uVar15 = 0;
                    goto LAB_010cba08;
                  }
                  break;
                }
                if ((uVar1 >> 0x12 & 1) == 0) {
                  pcVar14 = pcVar14 + 0x10;
                }
                else {
                  pcVar14 = (char *)(*(long *)(pcVar14 + 0x20) + 8);
                }
              }
            }
          }
          goto LAB_010cba64;
        }
        goto LAB_010cb8c0;
      }
LAB_010cb898:
      puVar19 = (undefined8 *)puVar19[1];
      iVar18 = 0;
    } while (puVar19 != (undefined8 *)0x0);
    if ((ulong)*(byte *)((long)param_1 + 0x21) <= (ulong)*(byte *)((long)param_1 + 0x22)) {
      return (long *)0x0;
    }
    puVar19 = (undefined8 *)*param_1;
    uVar11 = (ulong)*(byte *)((long)param_1 + 0x22) + 1;
    iVar18 = 0;
    *(char *)((long)param_1 + 0x22) = (char)uVar11;
  } while( true );
  while (uVar15 = uVar15 + 1, uVar11 != uVar15) {
LAB_010cba08:
    if ((*(int *)((long)param_1 + uVar15 * 4 + 0x2c) == *(int *)(pcVar14 + 0x2c)) &&
       (*(short *)((long)param_1 + uVar15 * 2 + 0x58) == *(short *)(pcVar14 + 0x30)))
    goto LAB_010cba38;
  }
LAB_010cba40:
  uVar2 = *(undefined4 *)(pcVar14 + 0x2c);
  *(undefined2 *)((long)param_1 + uVar11 * 2 + 0x58) = *(undefined2 *)(pcVar14 + 0x30);
  *(undefined4 *)((long)param_1 + uVar11 * 4 + 0x2c) = uVar2;
  uVar10 = (uint)*(ushort *)((long)plVar16 + 0x14);
  *(byte *)((long)param_1 + 0x21) = bVar4 + 1;
LAB_010cba64:
  if ((*(uint *)((long)param_1 + 0x24) & uVar10) != 0) {
    if (((uVar10 >> 8 & 1) == 0) && (param_1[2] != 0)) {
      lVar8 = *plVar16;
      plVar17 = *(long **)*puVar19;
      iVar6 = sqlite3IndexAffinityOk(lVar8,*(undefined1 *)(param_1 + 4));
      if (iVar6 != 0) {
        puVar7 = (undefined8 *)sqlite3ExprCompareCollSeq(plVar17,lVar8);
        if (puVar7 == (undefined8 *)0x0) {
          puVar7 = *(undefined8 **)(*plVar17 + 0x10);
        }
        pbVar12 = (byte *)*puVar7;
        pbVar13 = (byte *)param_1[2];
        do {
          bVar4 = *pbVar12;
          if (bVar4 == *pbVar13) {
            if (bVar4 == 0) goto code_r0x010cbae8;
          }
          else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar13]) break;
          pbVar12 = pbVar12 + 1;
          pbVar13 = pbVar13 + 1;
        } while( true );
      }
    }
    else {
LAB_010cbaec:
      if (((((uVar10 & 0x82) == 0) ||
           (pcVar14 = *(char **)(*plVar16 + 0x18), pcVar14 == (char *)0x0)) || (*pcVar14 != -0x5a))
         || ((*(int *)(pcVar14 + 0x2c) != *(int *)((long)param_1 + 0x2c) ||
             (*(short *)(pcVar14 + 0x30) != *(short *)(param_1 + 0xb))))) {
        param_1[1] = puVar19;
        *(int *)(param_1 + 5) = iVar18 + 1;
        return plVar16;
      }
    }
  }
LAB_010cb8c0:
  iVar18 = iVar18 + 1;
  plVar16 = plVar16 + 7;
  if (*(int *)((long)puVar19 + 0x14) <= iVar18) goto LAB_010cb898;
  goto LAB_010cb8d4;
LAB_010cba38:
  if ((uint)uVar15 == (uint)bVar4) goto LAB_010cba40;
  goto LAB_010cba64;
code_r0x010cbae8:
  uVar10 = (uint)*(ushort *)((long)plVar16 + 0x14);
  goto LAB_010cbaec;
}

