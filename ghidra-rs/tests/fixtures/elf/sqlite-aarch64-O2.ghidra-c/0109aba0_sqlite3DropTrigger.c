
void sqlite3DropTrigger(long *param_1,long param_2,int param_3)

{
  bool bVar1;
  uint *puVar2;
  undefined8 *puVar3;
  long *plVar4;
  uint uVar5;
  byte bVar6;
  uint uVar7;
  int iVar8;
  byte *pbVar9;
  uint uVar10;
  byte *pbVar11;
  ulong uVar12;
  undefined1 *puVar13;
  uint uVar14;
  byte *pbVar15;
  long lVar16;
  long lVar17;
  byte *pbVar18;
  long lVar19;
  
  lVar17 = *param_1;
  if (*(char *)(lVar17 + 99) == '\0') {
    if (*(char *)(lVar17 + 0xc5) == '\0') {
      uVar10 = *(uint *)(lVar17 + 0x2c);
      lVar16 = *(long *)(*(long *)(lVar17 + 0x20) + 0x18);
      *(undefined1 *)(lVar17 + 0x60) = *(undefined1 *)(lVar16 + 0x71);
      if (((*(byte *)(lVar16 + 0x72) & 1) == 0) &&
         (iVar8 = sqlite3InitOne(lVar17,0,param_1 + 1,0), iVar8 != 0)) {
LAB_0109aec0:
        *(int *)(param_1 + 3) = iVar8;
        *(int *)(param_1 + 6) = (int)param_1[6] + 1;
        goto LAB_0109aefc;
      }
      uVar14 = *(uint *)(lVar17 + 0x28);
      if (1 < (int)uVar14) {
        lVar16 = (ulong)uVar14 * 0x20 + -8;
        uVar12 = (ulong)uVar14;
        do {
          if (((*(ushort *)(*(long *)(*(long *)(lVar17 + 0x20) + lVar16) + 0x72) & 1) == 0) &&
             (iVar8 = sqlite3InitOne(lVar17,(int)uVar12 + -1,param_1 + 1,0), iVar8 != 0))
          goto LAB_0109aec0;
          lVar16 = lVar16 + -0x20;
          bVar1 = 2 < uVar12;
          uVar12 = uVar12 - 1;
        } while (bVar1);
      }
      if ((uVar10 & 1) == 0) {
        *(uint *)(lVar17 + 0x2c) = *(uint *)(lVar17 + 0x2c) & 0xfffffffe;
      }
      if (*(char *)(lVar17 + 0x6b) != '\0') {
        *(uint *)(lVar17 + 0x2c) = *(uint *)(lVar17 + 0x2c) | 0x10;
      }
    }
    pbVar18 = *(byte **)(param_2 + 0x10);
    if (0 < (int)*(uint *)(lVar17 + 0x28)) {
      pbVar11 = *(byte **)(param_2 + 0x18);
      uVar10 = 0;
      do {
        uVar12 = (ulong)(uVar10 ^ uVar10 < 2);
        if (pbVar18 != (byte *)0x0) {
          pbVar15 = *(byte **)(*(long *)(lVar17 + 0x20) + uVar12 * 0x20);
          pbVar9 = pbVar18;
          do {
            bVar6 = *pbVar15;
            if (bVar6 == *pbVar9) {
              if (bVar6 == 0) break;
            }
            else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar9]) {
              if (uVar10 != uVar10 < 2) goto LAB_0109ac24;
              pbVar15 = &DAT_01002ed9;
              pbVar9 = pbVar18;
              goto LAB_0109ace4;
            }
            pbVar15 = pbVar15 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
LAB_0109ac7c:
        lVar16 = *(long *)(*(long *)(lVar17 + 0x20) + uVar12 * 0x20 + 0x18);
        puVar2 = (uint *)(lVar16 + 0x38);
        if (*(long *)(lVar16 + 0x48) == 0) {
          uVar14 = *(uint *)(lVar16 + 0x3c);
        }
        else {
          bVar6 = *pbVar11;
          if (bVar6 == 0) {
            uVar14 = 0;
          }
          else {
            uVar14 = 0;
            pbVar15 = pbVar11;
            do {
              pbVar15 = pbVar15 + 1;
              uVar12 = (ulong)bVar6;
              bVar6 = *pbVar15;
              uVar14 = (uVar14 + (byte)sqlite3UpperToLower[uVar12]) * -0x61c8864f;
            } while (bVar6 != 0);
          }
          uVar5 = *puVar2;
          uVar7 = 0;
          if (uVar5 != 0) {
            uVar7 = uVar14 / uVar5;
          }
          puVar2 = (uint *)(*(long *)(lVar16 + 0x48) + (ulong)(uVar14 - uVar7 * uVar5) * 0x10);
          uVar14 = *puVar2;
        }
        if (uVar14 != 0) {
          puVar13 = (undefined1 *)(puVar2 + 2);
LAB_0109ad30:
          puVar13 = *(undefined1 **)puVar13;
          uVar14 = uVar14 - 1;
          pbVar15 = *(byte **)((long)puVar13 + 0x18);
          pbVar9 = pbVar11;
          do {
            bVar6 = *pbVar15;
            if (bVar6 == *pbVar9) {
              if (bVar6 == 0) goto LAB_0109ac1c;
            }
            else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar9]) goto LAB_0109ad74;
            pbVar15 = pbVar15 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
LAB_0109ac18:
        puVar13 = findElementWithHash_nullElement;
LAB_0109ac1c:
        if (*(long *)((long)puVar13 + 0x10) != 0) {
          sqlite3DropTriggerPtr(param_1);
          goto LAB_0109aefc;
        }
LAB_0109ac24:
        uVar10 = uVar10 + 1;
      } while (uVar10 != *(uint *)(lVar17 + 0x28));
    }
    if (param_3 == 0) {
      sqlite3ErrorMsg(param_1,"no such trigger: %S",param_2 + 8);
    }
    else {
      lVar16 = *param_1;
      iVar8 = *(int *)(lVar16 + 0x28);
      if (0 < iVar8) {
        lVar19 = 0;
        do {
          puVar3 = (undefined8 *)(*(long *)(lVar16 + 0x20) + lVar19 * 0x20);
          if (puVar3[1] != 0) {
            if (pbVar18 != (byte *)0x0) {
              pbVar15 = (byte *)*puVar3;
              pbVar11 = pbVar18;
              do {
                bVar6 = *pbVar11;
                if (bVar6 == *pbVar15) {
                  if (bVar6 == 0) break;
                }
                else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar15])
                goto LAB_0109adc0;
                pbVar11 = pbVar11 + 1;
                pbVar15 = pbVar15 + 1;
              } while( true );
            }
            uVar10 = 1 << (ulong)((uint)lVar19 & 0x1f);
            plVar4 = param_1;
            if ((long *)param_1[0x14] != (long *)0x0) {
              plVar4 = (long *)param_1[0x14];
            }
            if (((*(uint *)((long)plVar4 + 0x74) & uVar10) == 0) &&
               (*(uint *)((long)plVar4 + 0x74) = *(uint *)((long)plVar4 + 0x74) | uVar10,
               lVar19 == 1)) {
              sqlite3OpenTempDatabase();
              iVar8 = *(int *)(lVar16 + 0x28);
            }
          }
LAB_0109adc0:
          lVar19 = lVar19 + 1;
        } while (lVar19 < iVar8);
      }
    }
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
  }
LAB_0109aefc:
  sqlite3SrcListDelete(lVar17,param_2);
  return;
LAB_0109ace4:
  bVar6 = *pbVar15;
  if (bVar6 == *pbVar9) {
    if (bVar6 == 0) goto LAB_0109ac7c;
  }
  else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar9]) goto LAB_0109ac24;
  pbVar15 = pbVar15 + 1;
  pbVar9 = pbVar9 + 1;
  goto LAB_0109ace4;
LAB_0109ad74:
  if (uVar14 == 0) goto LAB_0109ac18;
  goto LAB_0109ad30;
}

