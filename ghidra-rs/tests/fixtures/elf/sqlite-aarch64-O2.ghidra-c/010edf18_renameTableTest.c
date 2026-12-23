
void renameTableTest(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  ushort uVar2;
  int iVar3;
  long lVar4;
  ulong *puVar5;
  long lVar6;
  int *piVar7;
  undefined8 *puVar8;
  uint uVar9;
  long *plVar10;
  byte *pbVar11;
  byte *pbVar12;
  long lVar13;
  byte *pbVar14;
  ulong uVar15;
  undefined8 uVar16;
  uint uVar17;
  undefined8 uVar18;
  ulong uVar19;
  undefined1 *local_230;
  undefined8 local_228;
  undefined8 uStack_220;
  undefined8 local_218;
  undefined8 uStack_210;
  undefined8 local_208;
  undefined8 uStack_200;
  undefined1 auStack_1f8 [24];
  int local_1e0;
  int local_1c8;
  long local_c0;
  long local_b0;
  
  lVar4 = *param_3;
  lVar13 = *(long *)(*param_1 + 0x28);
  if (lVar4 == 0) {
LAB_010edf98:
    pbVar14 = (byte *)0x0;
    lVar4 = param_3[1];
    if (lVar4 != 0) goto LAB_010edfa4;
LAB_010edfdc:
    lVar4 = 0;
  }
  else {
    if ((((*(ushort *)(lVar4 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x01')) {
      pbVar14 = *(byte **)(lVar4 + 0x10);
      lVar4 = param_3[1];
    }
    else {
      if ((*(ushort *)(lVar4 + 8) & 1) != 0) goto LAB_010edf98;
      pbVar14 = (byte *)valueToText(lVar4,1);
      lVar4 = param_3[1];
    }
    if (lVar4 == 0) goto LAB_010edfdc;
LAB_010edfa4:
    if ((((*(ushort *)(lVar4 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x01')) {
      lVar4 = *(long *)(lVar4 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar4 + 8) & 1) != 0) goto LAB_010edfdc;
      lVar4 = valueToText(lVar4,1);
    }
  }
  puVar5 = (ulong *)param_3[4];
  uVar2 = (ushort)puVar5[1];
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (puVar5[2] == 0)) {
        uVar15 = 0;
      }
      else {
        uVar15 = memIntValue();
      }
    }
    else {
      uVar15 = doubleToInt64(*puVar5);
    }
  }
  else {
    uVar15 = *puVar5;
  }
  lVar6 = param_3[5];
  uVar18 = *(undefined8 *)(lVar13 + 0x30);
  if (lVar6 == 0) {
LAB_010ee074:
    lVar6 = 0;
  }
  else if ((((*(ushort *)(lVar6 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar6 + 10) == '\x01'))
  {
    lVar6 = *(long *)(lVar6 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar6 + 8) & 1) != 0) goto LAB_010ee074;
    lVar6 = valueToText(lVar6,1);
  }
  piVar7 = (int *)param_3[6];
  uVar2 = *(ushort *)(piVar7 + 2);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if (((uVar2 & 0x12) == 0) || (*(long *)(piVar7 + 4) == 0)) {
        iVar3 = 0;
      }
      else {
        iVar3 = memIntValue();
      }
    }
    else {
      iVar3 = doubleToInt64(*(undefined8 *)piVar7);
    }
  }
  else {
    iVar3 = *piVar7;
  }
  uVar16 = *(undefined8 *)(lVar13 + 0x1f0);
  *(undefined8 *)(lVar13 + 0x1f0) = 0;
  if ((pbVar14 == (byte *)0x0) || (lVar4 == 0)) goto LAB_010ee2d0;
  uVar19 = *(ulong *)(lVar13 + 0x30);
  if (iVar3 != 0) {
    *(ulong *)(lVar13 + 0x30) = uVar19 & 0xffffffff9fffffff;
  }
  iVar3 = renameParseSql(auStack_1f8,pbVar14,lVar13,lVar4,uVar15 & 0xffffffff);
  *(ulong *)(lVar13 + 0x30) = *(ulong *)(lVar13 + 0x30) | uVar19 & 0x60000000;
  if (iVar3 == 0) {
    uVar17 = (uint)uVar18;
    if ((((uVar17 >> 0x1a & 1) == 0) && (local_c0 != 0)) && (*(char *)(local_c0 + 0x3f) == '\x02'))
    {
      local_230 = auStack_1f8;
      uStack_200 = 0;
      local_208 = 0;
      uStack_210 = 0;
      local_218 = 0;
      uStack_220 = 0;
      local_228 = 0;
      sqlite3SelectPrep(auStack_1f8,*(undefined8 *)(local_c0 + 0x40),&local_230);
      if (local_1c8 != 0 && local_1e0 != 0) goto LAB_010ee118;
    }
    else if (local_b0 != 0) {
      if (((uVar17 >> 0x1a & 1) == 0) && (iVar3 = renameResolveTrigger(auStack_1f8), iVar3 != 0))
      goto LAB_010ee118;
      if (*(long *)(local_b0 + 0x30) == 0) {
        uVar17 = 0xffff8000;
      }
      else {
        uVar17 = 0xffffffff;
        plVar10 = (long *)(*(long *)(lVar13 + 0x20) + 0x18);
        do {
          lVar4 = *plVar10;
          uVar17 = uVar17 + 1;
          plVar10 = plVar10 + 4;
        } while (lVar4 != *(long *)(local_b0 + 0x30));
      }
      uVar9 = *(int *)(lVar13 + 0x28) - 1;
      uVar15 = (ulong)uVar9;
      if (*(int *)(lVar13 + 0x28) < 1) {
LAB_010ee290:
        if (uVar17 == uVar9) {
LAB_010ee298:
          puVar8 = (undefined8 *)*param_1;
          if ((*(ushort *)(puVar8 + 1) & 0x2400) == 0) {
            *puVar8 = 1;
            *(undefined2 *)(puVar8 + 1) = 4;
          }
          else {
            vdbeReleaseAndSetInt64(puVar8,1);
          }
        }
      }
      else {
        puVar8 = (undefined8 *)(*(long *)(lVar13 + 0x20) + uVar15 * 0x20);
        do {
          uVar9 = (uint)uVar15;
          pbVar11 = (byte *)*puVar8;
          if (pbVar11 != (byte *)0x0) {
            pbVar12 = pbVar14;
            do {
              bVar1 = *pbVar11;
              if (bVar1 == *pbVar12) {
                if (bVar1 == 0) goto LAB_010ee290;
              }
              else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar12]) break;
              pbVar11 = pbVar11 + 1;
              pbVar12 = pbVar12 + 1;
            } while( true );
          }
          if (uVar9 == 0) {
            pbVar11 = &DAT_01002ed9;
            pbVar12 = pbVar14;
            do {
              bVar1 = *pbVar11;
              if (bVar1 == *pbVar12) {
                if (bVar1 == 0) {
                  uVar9 = 0;
                  goto LAB_010ee290;
                }
              }
              else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar12]) break;
              pbVar11 = pbVar11 + 1;
              pbVar12 = pbVar12 + 1;
            } while( true );
          }
          uVar15 = (ulong)(uVar9 - 1);
          puVar8 = puVar8 + -4;
        } while (0 < (int)uVar9);
        if (uVar17 == 0xffffffff) goto LAB_010ee298;
      }
    }
  }
  else {
LAB_010ee118:
    if (lVar6 != 0) {
      renameColumnParseError(param_1,lVar6,param_3[2],param_3[3],auStack_1f8);
    }
  }
  renameParseCleanup(auStack_1f8);
LAB_010ee2d0:
  *(undefined8 *)(lVar13 + 0x1f0) = uVar16;
  return;
}

