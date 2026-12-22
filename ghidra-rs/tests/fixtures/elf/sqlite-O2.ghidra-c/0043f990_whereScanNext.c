
long * whereScanNext(undefined8 *param_1)

{
  short sVar1;
  undefined2 uVar2;
  int iVar3;
  char *pcVar4;
  long *plVar5;
  byte bVar6;
  int iVar7;
  long *plVar8;
  ushort uVar9;
  long lVar10;
  uint uVar11;
  long lVar12;
  ulong uVar13;
  long *plVar14;
  int iVar15;
  undefined8 *puVar16;
  
  iVar15 = *(int *)(param_1 + 5);
  puVar16 = (undefined8 *)param_1[1];
  bVar6 = *(byte *)((long)param_1 + 0x22);
  do {
    sVar1 = *(short *)((long)param_1 + (long)(int)(bVar6 - 1) * 2 + 0x58);
    iVar3 = *(int *)((long)param_1 + (long)(int)(bVar6 - 1) * 4 + 0x2c);
    do {
      if (iVar15 < *(int *)((long)puVar16 + 0x14)) {
        plVar14 = (long *)((long)iVar15 * 0x38 + puVar16[4]);
LAB_0043f9f2:
        do {
          if ((*(int *)((long)plVar14 + 0x1c) != iVar3) || ((int)plVar14[4] != (int)sVar1))
          goto LAB_0043f9e0;
          if (sVar1 != -2) {
LAB_0043fa09:
            if ((1 < *(byte *)((long)param_1 + 0x22)) && ((*(byte *)(*plVar14 + 4) & 1) != 0))
            goto LAB_0043f9e0;
            uVar9 = *(ushort *)((long)plVar14 + 0x14);
            if (((uVar9 & 0x800) != 0) && (bVar6 = *(byte *)((long)param_1 + 0x21), bVar6 < 0xb)) {
              pcVar4 = *(char **)(*plVar14 + 0x18);
              while (pcVar4 != (char *)0x0) {
                uVar11 = *(uint *)(pcVar4 + 4);
                if ((uVar11 & 0x41000) == 0) {
                  if ((*pcVar4 == -0x5a) && ((uVar11 & 8) == 0)) {
                    if (bVar6 != 0) {
                      uVar13 = 0;
                      goto LAB_0043fc30;
                    }
                    uVar11 = 0;
                    goto LAB_0043fc4c;
                  }
                  break;
                }
                if ((uVar11 & 0x40000) == 0) {
                  pcVar4 = *(char **)(pcVar4 + 0x10);
                }
                else {
                  pcVar4 = *(char **)(*(long *)(pcVar4 + 0x20) + 8);
                }
              }
            }
            goto LAB_0043fa31;
          }
          lVar10 = *(long *)(*plVar14 + 0x10);
          for (lVar12 = param_1[3]; lVar12 != 0; lVar12 = *(long *)(*(long *)(lVar12 + 0x20) + 8)) {
            while( true ) {
              if ((*(uint *)(lVar12 + 4) & 0x41000) == 0) {
                if (lVar10 != 0) goto LAB_0043fafd;
                goto LAB_0043f9e0;
              }
              if ((*(uint *)(lVar12 + 4) & 0x40000) != 0) break;
              lVar12 = *(long *)(lVar12 + 0x10);
              if (lVar12 == 0) goto LAB_0043fae3;
            }
          }
LAB_0043fae3:
          if (lVar10 == 0) goto LAB_0043fa09;
LAB_0043fafd:
          do {
            if ((*(uint *)(lVar10 + 4) & 0x41000) == 0) {
              if ((lVar12 == 0) ||
                 (iVar7 = sqlite3ExprCompare_part_0(0,lVar10,lVar12,iVar3), iVar7 != 0))
              goto LAB_0043f9e0;
              goto LAB_0043fa09;
            }
            if ((*(uint *)(lVar10 + 4) & 0x40000) == 0) {
              lVar10 = *(long *)(lVar10 + 0x10);
              if (lVar10 == 0) break;
              goto LAB_0043fafd;
            }
            lVar10 = *(long *)(*(long *)(lVar10 + 0x20) + 8);
          } while (lVar10 != 0);
          if (lVar12 == 0) goto LAB_0043fa09;
          iVar15 = iVar15 + 1;
          plVar14 = plVar14 + 7;
        } while (iVar15 < *(int *)((long)puVar16 + 0x14));
      }
LAB_0043fb40:
      puVar16 = (undefined8 *)puVar16[1];
      iVar15 = 0;
    } while (puVar16 != (undefined8 *)0x0);
    if (*(byte *)((long)param_1 + 0x21) <= *(byte *)((long)param_1 + 0x22)) {
      return (long *)0x0;
    }
    bVar6 = *(byte *)((long)param_1 + 0x22) + 1;
    puVar16 = (undefined8 *)*param_1;
    *(byte *)((long)param_1 + 0x22) = bVar6;
  } while( true );
LAB_0043fc30:
  if ((*(int *)((long)param_1 + uVar13 * 4 + 0x2c) == *(int *)(pcVar4 + 0x2c)) &&
     (*(short *)((long)param_1 + uVar13 * 2 + 0x58) == *(short *)(pcVar4 + 0x30)))
  goto LAB_0043fc43;
  if ((int)(uint)bVar6 <= (int)(uVar13 + 1)) goto LAB_0043fd0b;
  uVar13 = uVar13 + 1;
  goto LAB_0043fc30;
LAB_0043fd0b:
  uVar13 = (ulong)((int)uVar13 + 1);
LAB_0043fc43:
  uVar11 = (uint)uVar13;
  if (bVar6 == uVar11) {
LAB_0043fc4c:
    uVar2 = *(undefined2 *)(pcVar4 + 0x30);
    *(int *)((long)param_1 + (long)(int)uVar11 * 4 + 0x2c) = *(int *)(pcVar4 + 0x2c);
    *(undefined2 *)((long)param_1 + (long)(int)uVar11 * 2 + 0x58) = uVar2;
    *(byte *)((long)param_1 + 0x21) = bVar6 + 1;
  }
LAB_0043fa31:
  if (((ushort)*(undefined4 *)((long)param_1 + 0x24) & uVar9) == 0) goto LAB_0043f9e0;
  if ((param_1[2] != 0) && ((uVar9 & 0x100) == 0)) {
    lVar10 = *plVar14;
    iVar7 = sqlite3IndexAffinityOk(lVar10,(int)*(char *)(param_1 + 4));
    if (iVar7 != 0) {
      plVar5 = *(long **)*puVar16;
      if ((*(byte *)(lVar10 + 5) & 2) == 0) {
        plVar8 = (long *)sqlite3BinaryCompareCollSeq
                                   (plVar5,*(undefined8 *)(lVar10 + 0x10),
                                    *(undefined8 *)(lVar10 + 0x18));
      }
      else {
        plVar8 = (long *)sqlite3BinaryCompareCollSeq
                                   (plVar5,*(undefined8 *)(lVar10 + 0x18),
                                    *(undefined8 *)(lVar10 + 0x10));
      }
      if (plVar8 == (long *)0x0) {
        plVar8 = *(long **)(*plVar5 + 0x10);
      }
      lVar10 = 0;
      do {
        bVar6 = *(byte *)(*plVar8 + lVar10);
        if (bVar6 == *(byte *)(param_1[2] + lVar10)) {
          if (bVar6 == 0) goto code_r0x0043fd02;
        }
        else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*(byte *)(param_1[2] + lVar10)])
        break;
        lVar10 = lVar10 + 1;
      } while( true );
    }
    goto LAB_0043f9e0;
  }
LAB_0043fa4c:
  if (((((uVar9 & 0x82) == 0) || (pcVar4 = *(char **)(*plVar14 + 0x18), pcVar4 == (char *)0x0)) ||
      (*pcVar4 != -0x5a)) ||
     ((*(int *)(pcVar4 + 0x2c) != *(int *)((long)param_1 + 0x2c) ||
      (*(short *)(pcVar4 + 0x30) != *(short *)(param_1 + 0xb))))) {
    param_1[1] = puVar16;
    *(int *)(param_1 + 5) = iVar15 + 1;
    return plVar14;
  }
LAB_0043f9e0:
  iVar15 = iVar15 + 1;
  plVar14 = plVar14 + 7;
  if (*(int *)((long)puVar16 + 0x14) <= iVar15) goto LAB_0043fb40;
  goto LAB_0043f9f2;
code_r0x0043fd02:
  uVar9 = *(ushort *)((long)plVar14 + 0x14);
  goto LAB_0043fa4c;
}

