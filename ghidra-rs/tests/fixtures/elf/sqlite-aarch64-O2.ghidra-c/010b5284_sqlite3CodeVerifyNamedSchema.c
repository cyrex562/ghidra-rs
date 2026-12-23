
void sqlite3CodeVerifyNamedSchema(long *param_1,byte *param_2)

{
  undefined8 *puVar1;
  long *plVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  byte *pbVar6;
  byte *pbVar7;
  long lVar8;
  long lVar9;
  
  lVar8 = *param_1;
  iVar5 = *(int *)(lVar8 + 0x28);
  if (0 < iVar5) {
    lVar9 = 0;
    do {
      puVar1 = (undefined8 *)(*(long *)(lVar8 + 0x20) + lVar9 * 0x20);
      if (puVar1[1] != 0) {
        if (param_2 != (byte *)0x0) {
          pbVar6 = (byte *)*puVar1;
          pbVar7 = param_2;
          do {
            bVar3 = *pbVar7;
            if (bVar3 == *pbVar6) {
              if (bVar3 == 0) break;
            }
            else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar6]) goto LAB_010b52e0;
            pbVar7 = pbVar7 + 1;
            pbVar6 = pbVar6 + 1;
          } while( true );
        }
        uVar4 = 1 << (ulong)((uint)lVar9 & 0x1f);
        plVar2 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar2 = (long *)param_1[0x14];
        }
        if (((*(uint *)((long)plVar2 + 0x74) & uVar4) == 0) &&
           (*(uint *)((long)plVar2 + 0x74) = *(uint *)((long)plVar2 + 0x74) | uVar4, lVar9 == 1)) {
          sqlite3OpenTempDatabase();
          iVar5 = *(int *)(lVar8 + 0x28);
        }
      }
LAB_010b52e0:
      lVar9 = lVar9 + 1;
    } while (lVar9 < iVar5);
  }
  return;
}

