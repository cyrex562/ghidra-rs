
void sqlite3FkDropTable(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  uint *puVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  byte bVar5;
  uint uVar6;
  undefined8 uVar7;
  byte *pbVar8;
  undefined8 *puVar9;
  undefined1 *puVar10;
  uint uVar11;
  long lVar12;
  ulong uVar13;
  byte *pbVar14;
  byte *pbVar15;
  long lVar16;
  long lVar17;
  
  lVar17 = *param_1;
  if ((*(byte *)(lVar17 + 0x31) >> 6 & 1) == 0) {
    return;
  }
  if (*(char *)((long)param_3 + 0x3f) != '\0') {
    return;
  }
  lVar16 = param_1[2];
  if (lVar16 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar17 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar16 = sqlite3VdbeCreate(param_1);
  }
  lVar12 = param_3[0xc];
  pbVar8 = (byte *)*param_3;
  puVar1 = (uint *)(lVar12 + 0x50);
  if (*(long *)(lVar12 + 0x60) == 0) {
    uVar11 = *(uint *)(lVar12 + 0x54);
  }
  else {
    bVar5 = *pbVar8;
    if (bVar5 == 0) {
      uVar11 = 0;
    }
    else {
      uVar11 = 0;
      pbVar14 = pbVar8;
      do {
        pbVar14 = pbVar14 + 1;
        uVar13 = (ulong)bVar5;
        bVar5 = *pbVar14;
        uVar11 = (uVar11 + (byte)sqlite3UpperToLower[uVar13]) * -0x61c8864f;
      } while (bVar5 != 0);
    }
    uVar4 = *puVar1;
    uVar6 = 0;
    if (uVar4 != 0) {
      uVar6 = uVar11 / uVar4;
    }
    puVar1 = (uint *)(*(long *)(lVar12 + 0x60) + (ulong)(uVar11 - uVar6 * uVar4) * 0x10);
    uVar11 = *puVar1;
  }
  if (uVar11 != 0) {
    puVar10 = (undefined1 *)(puVar1 + 2);
LAB_010b5694:
    puVar10 = *(undefined1 **)puVar10;
    uVar11 = uVar11 - 1;
    pbVar14 = *(byte **)((long)puVar10 + 0x18);
    pbVar15 = pbVar8;
    do {
      bVar5 = *pbVar14;
      if (bVar5 == *pbVar15) {
        if (bVar5 == 0) goto LAB_010b55c0;
      }
      else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar15]) goto LAB_010b56d8;
      pbVar14 = pbVar14 + 1;
      pbVar15 = pbVar15 + 1;
    } while( true );
  }
  puVar10 = findElementWithHash_nullElement;
LAB_010b55c0:
  if (*(long *)((long)puVar10 + 0x10) == 0) {
    for (lVar12 = param_3[9]; lVar12 != 0; lVar12 = *(long *)(lVar12 + 8)) {
      if ((*(char *)(lVar12 + 0x2c) != '\0') || ((*(byte *)(lVar17 + 0x32) >> 3 & 1) != 0)) {
        iVar2 = *(int *)(lVar16 + 0x98);
        iVar3 = *(int *)(lVar16 + 0x9c);
        uVar11 = *(int *)((long)param_1 + 0x44) - 1;
        *(uint *)((long)param_1 + 0x44) = uVar11;
        if (iVar2 < iVar3) {
          puVar9 = (undefined8 *)(*(long *)(lVar16 + 0x90) + (long)iVar2 * 0x18);
          *(int *)(lVar16 + 0x98) = iVar2 + 1;
          *puVar9 = 0x100000030;
          *(uint *)(puVar9 + 1) = uVar11;
          *(undefined4 *)((long)puVar9 + 0xc) = 0;
          puVar9[2] = 0;
        }
        else {
          growOp3(lVar16,0x30,1,uVar11,0);
        }
        goto LAB_010b55cc;
      }
    }
  }
  else {
    uVar11 = 0;
LAB_010b55cc:
    *(undefined1 *)((long)param_1 + 199) = 1;
    uVar7 = sqlite3SrcListDup(lVar17,param_2,0);
    sqlite3DeleteFrom(param_1,uVar7,0);
    *(undefined1 *)((long)param_1 + 199) = 0;
    if ((*(byte *)(lVar17 + 0x32) >> 3 & 1) == 0) {
      iVar2 = *(int *)(lVar16 + 0x98);
      if (iVar2 < *(int *)(lVar16 + 0x9c)) {
        puVar9 = (undefined8 *)(*(long *)(lVar16 + 0x90) + (long)iVar2 * 0x18);
        *(int *)(lVar16 + 0x98) = iVar2 + 1;
        *puVar9 = 0x30;
        *(int *)(puVar9 + 1) = iVar2 + 2;
        *(undefined4 *)((long)puVar9 + 0xc) = 0;
        puVar9[2] = 0;
        lVar17 = param_1[2];
      }
      else {
        growOp3(lVar16,0x30,0,iVar2 + 2,0);
        lVar17 = param_1[2];
      }
      if (lVar17 == 0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        lVar17 = sqlite3VdbeCreate(param_1);
      }
      if ((long *)param_1[0x14] != (long *)0x0) {
        param_1 = (long *)param_1[0x14];
      }
      *(undefined1 *)((long)param_1 + 0x21) = 1;
      sqlite3VdbeAddOp4(lVar17,0x45,0x313,2,0,0,0xffffffff);
      if (0 < (int)*(uint *)(lVar17 + 0x98)) {
        *(undefined2 *)(*(long *)(lVar17 + 0x90) + (ulong)*(uint *)(lVar17 + 0x98) * 0x18 + -0x16) =
             4;
      }
    }
    if (uVar11 != 0) {
      lVar17 = *(long *)(lVar16 + 0x18);
      if (*(int *)(lVar17 + 0x44) + *(int *)(lVar17 + 0x48) < 0) {
        resizeResolveLabel(lVar17,lVar16);
        return;
      }
      *(undefined4 *)(*(long *)(lVar17 + 0x50) + (long)(int)~uVar11 * 4) =
           *(undefined4 *)(lVar16 + 0x98);
    }
  }
  return;
LAB_010b56d8:
  if (uVar11 == 0) goto code_r0x010b56dc;
  goto LAB_010b5694;
code_r0x010b56dc:
  puVar10 = findElementWithHash_nullElement;
  goto LAB_010b55c0;
}

