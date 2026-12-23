
void sqlite3FkActions(long *param_1,undefined8 *param_2,undefined8 param_3,undefined4 param_4,
                     long param_5,int param_6)

{
  int iVar1;
  uint *puVar2;
  undefined8 *puVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  long *plVar7;
  long *plVar8;
  long lVar9;
  byte *pbVar10;
  undefined1 *puVar11;
  uint uVar12;
  long lVar13;
  ulong uVar14;
  long lVar15;
  byte *pbVar16;
  byte *pbVar17;
  ushort uVar18;
  
  if ((*(byte *)(*param_1 + 0x31) >> 6 & 1) == 0) {
    return;
  }
  lVar13 = param_2[0xc];
  pbVar10 = (byte *)*param_2;
  puVar2 = (uint *)(lVar13 + 0x50);
  if (*(long *)(lVar13 + 0x60) == 0) {
    uVar12 = *(uint *)(lVar13 + 0x54);
  }
  else {
    bVar5 = *pbVar10;
    if (bVar5 == 0) {
      uVar12 = 0;
    }
    else {
      uVar12 = 0;
      pbVar16 = pbVar10;
      do {
        pbVar16 = pbVar16 + 1;
        uVar14 = (ulong)bVar5;
        bVar5 = *pbVar16;
        uVar12 = (uVar12 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
      } while (bVar5 != 0);
    }
    uVar4 = *puVar2;
    uVar6 = 0;
    if (uVar4 != 0) {
      uVar6 = uVar12 / uVar4;
    }
    puVar2 = (uint *)(*(long *)(lVar13 + 0x60) + (ulong)(uVar12 - uVar6 * uVar4) * 0x10);
    uVar12 = *puVar2;
  }
  if (uVar12 != 0) {
    puVar11 = (undefined1 *)(puVar2 + 2);
LAB_010d9404:
    puVar11 = *(undefined1 **)puVar11;
    uVar12 = uVar12 - 1;
    pbVar16 = *(byte **)((long)puVar11 + 0x18);
    pbVar17 = pbVar10;
    do {
      bVar5 = *pbVar16;
      if (bVar5 == *pbVar17) {
        if (bVar5 == 0) goto LAB_010d91f4;
      }
      else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar17]) goto LAB_010d9448;
      pbVar16 = pbVar16 + 1;
      pbVar17 = pbVar17 + 1;
    } while( true );
  }
  puVar11 = findElementWithHash_nullElement;
LAB_010d91f4:
  lVar13 = *(long *)((long)puVar11 + 0x10);
  do {
    if (lVar13 == 0) {
      return;
    }
    if (param_5 == 0) {
LAB_010d92d4:
      plVar7 = (long *)fkActionTrigger(param_1,param_2,lVar13,param_3);
      if (plVar7 != (long *)0x0) {
        lVar15 = param_1[2];
        if (lVar15 == 0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          lVar15 = sqlite3VdbeCreate(param_1);
        }
        plVar8 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar8 = (long *)param_1[0x14];
        }
        for (plVar8 = (long *)plVar8[0x2e]; plVar8 != (long *)0x0; plVar8 = (long *)plVar8[1]) {
          if (((long *)*plVar8 == plVar7) && ((int)plVar8[3] == 2)) goto LAB_010d9370;
        }
        plVar8 = (long *)codeRowTrigger(param_1,plVar7,param_2,2);
        if (plVar8 != (long *)0x0) {
LAB_010d9370:
          if (*plVar7 == 0) {
            uVar18 = 0;
          }
          else {
            uVar18 = (ushort)((*(byte *)(*param_1 + 0x31) & 0x20) == 0);
          }
          lVar9 = plVar8[2];
          iVar1 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = iVar1;
          sqlite3VdbeAddOp4(lVar15,0x2f,param_4,0,iVar1,lVar9,0xfffffffc);
          if (0 < (int)*(uint *)(lVar15 + 0x98)) {
            *(ushort *)(*(long *)(lVar15 + 0x90) + (ulong)*(uint *)(lVar15 + 0x98) * 0x18 + -0x16) =
                 uVar18;
          }
        }
      }
    }
    else if (0 < (int)*(uint *)(lVar13 + 0x28)) {
      uVar14 = 0;
      do {
        if (0 < *(short *)((long)param_2 + 0x36)) {
          lVar15 = 0;
          pbVar10 = *(byte **)(lVar13 + uVar14 * 0x10 + 0x48);
          do {
            if ((-1 < *(int *)(param_5 + lVar15 * 4)) ||
               ((param_6 != 0 && (lVar15 == *(short *)((long)param_2 + 0x34))))) {
              puVar3 = (undefined8 *)(param_2[1] + lVar15 * 0x10);
              if (pbVar10 != (byte *)0x0) {
                pbVar16 = (byte *)*puVar3;
                pbVar17 = pbVar10;
                do {
                  bVar5 = *pbVar16;
                  if (bVar5 == *pbVar17) {
                    if (bVar5 == 0) goto LAB_010d92d4;
                  }
                  else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar17])
                  goto LAB_010d9258;
                  pbVar16 = pbVar16 + 1;
                  pbVar17 = pbVar17 + 1;
                } while( true );
              }
              if ((*(ushort *)((long)puVar3 + 0xe) & 1) != 0) goto LAB_010d92d4;
            }
LAB_010d9258:
            lVar15 = lVar15 + 1;
          } while (lVar15 != *(short *)((long)param_2 + 0x36));
        }
        uVar14 = uVar14 + 1;
      } while (uVar14 != *(uint *)(lVar13 + 0x28));
    }
    lVar13 = *(long *)(lVar13 + 0x18);
  } while( true );
LAB_010d9448:
  if (uVar12 == 0) goto code_r0x010d944c;
  goto LAB_010d9404;
code_r0x010d944c:
  puVar11 = findElementWithHash_nullElement;
  goto LAB_010d91f4;
}

