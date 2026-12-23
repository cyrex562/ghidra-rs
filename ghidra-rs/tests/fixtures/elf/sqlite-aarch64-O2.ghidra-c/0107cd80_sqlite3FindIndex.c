
long sqlite3FindIndex(long param_1,byte *param_2,byte *param_3)

{
  uint *puVar1;
  undefined8 *puVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  long lVar8;
  undefined1 *puVar9;
  byte *pbVar10;
  byte *pbVar11;
  ulong uVar12;
  
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    uVar6 = 0;
    do {
      puVar2 = (undefined8 *)(*(long *)(param_1 + 0x20) + (ulong)(uVar6 ^ uVar6 < 2) * 0x20);
      lVar8 = puVar2[3];
      if (param_3 != (byte *)0x0) {
        pbVar11 = (byte *)*puVar2;
        pbVar10 = param_3;
        do {
          bVar4 = *pbVar11;
          if (bVar4 == *pbVar10) {
            if (bVar4 == 0) break;
          }
          else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar10]) {
            if (uVar6 != uVar6 < 2) goto LAB_0107cdc4;
            pbVar11 = &DAT_01002ed9;
            pbVar10 = param_3;
            goto LAB_0107ce80;
          }
          pbVar11 = pbVar11 + 1;
          pbVar10 = pbVar10 + 1;
        } while( true );
      }
LAB_0107ce20:
      puVar1 = (uint *)(lVar8 + 0x20);
      if (*(long *)(lVar8 + 0x30) == 0) {
        uVar7 = *(uint *)(lVar8 + 0x24);
      }
      else {
        bVar4 = *param_2;
        if (bVar4 == 0) {
          uVar7 = 0;
        }
        else {
          uVar7 = 0;
          pbVar11 = param_2;
          do {
            uVar12 = (ulong)bVar4;
            pbVar11 = pbVar11 + 1;
            bVar4 = *pbVar11;
            uVar7 = (uVar7 + (byte)sqlite3UpperToLower[uVar12]) * -0x61c8864f;
          } while (bVar4 != 0);
        }
        uVar3 = *puVar1;
        uVar5 = 0;
        if (uVar3 != 0) {
          uVar5 = uVar7 / uVar3;
        }
        puVar1 = (uint *)(*(long *)(lVar8 + 0x30) + (ulong)(uVar7 - uVar5 * uVar3) * 0x10);
        uVar7 = *puVar1;
      }
      if (uVar7 != 0) {
        puVar9 = (undefined1 *)(puVar1 + 2);
LAB_0107cecc:
        puVar9 = *(undefined1 **)puVar9;
        uVar7 = uVar7 - 1;
        pbVar11 = *(byte **)((long)puVar9 + 0x18);
        pbVar10 = param_2;
        do {
          bVar4 = *pbVar11;
          if (bVar4 == *pbVar10) {
            if (bVar4 == 0) goto LAB_0107cdbc;
          }
          else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar10]) goto LAB_0107cf10;
          pbVar11 = pbVar11 + 1;
          pbVar10 = pbVar10 + 1;
        } while( true );
      }
LAB_0107cdb8:
      puVar9 = findElementWithHash_nullElement;
LAB_0107cdbc:
      if (*(long *)((long)puVar9 + 0x10) != 0) {
        return *(long *)((long)puVar9 + 0x10);
      }
LAB_0107cdc4:
      uVar6 = uVar6 + 1;
    } while (uVar6 != *(uint *)(param_1 + 0x28));
  }
  return 0;
LAB_0107ce80:
  bVar4 = *pbVar11;
  if (bVar4 == *pbVar10) {
    if (bVar4 == 0) goto LAB_0107ce20;
  }
  else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar10]) goto LAB_0107cdc4;
  pbVar11 = pbVar11 + 1;
  pbVar10 = pbVar10 + 1;
  goto LAB_0107ce80;
LAB_0107cf10:
  if (uVar7 == 0) goto LAB_0107cdb8;
  goto LAB_0107cecc;
}

