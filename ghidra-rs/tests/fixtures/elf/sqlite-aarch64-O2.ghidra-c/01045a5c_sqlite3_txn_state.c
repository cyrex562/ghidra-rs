
uint sqlite3_txn_state(long param_1,byte *param_2)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  byte *pbVar4;
  byte *pbVar5;
  int iVar6;
  ulong uVar7;
  long *plVar8;
  undefined8 *puVar9;
  uint uVar10;
  
  iVar2 = *(int *)(param_1 + 0x28);
  if (param_2 == (byte *)0x0) {
    iVar6 = 0;
    iVar2 = iVar2 + -1;
    if (-1 < iVar2) {
LAB_01045b4c:
      iVar2 = (iVar2 - iVar6) + 1;
      plVar8 = (long *)(*(long *)(param_1 + 0x20) + (long)iVar6 * 0x20 + 8);
      uVar3 = 0xffffffff;
      do {
        uVar10 = 0;
        if (*plVar8 != 0) {
          uVar10 = (uint)*(byte *)(*plVar8 + 0x10);
        }
        if ((int)uVar10 <= (int)uVar3) {
          uVar10 = uVar3;
        }
        iVar2 = iVar2 + -1;
        plVar8 = plVar8 + 4;
        uVar3 = uVar10;
      } while (iVar2 != 0);
      return uVar10;
    }
  }
  else {
    uVar7 = (ulong)(iVar2 - 1);
    if (0 < iVar2) {
      puVar9 = (undefined8 *)(*(long *)(param_1 + 0x20) + uVar7 * 0x20);
      do {
        pbVar4 = (byte *)*puVar9;
        iVar6 = (int)uVar7;
        if (pbVar4 != (byte *)0x0) {
          pbVar5 = param_2;
          do {
            bVar1 = *pbVar4;
            if (bVar1 == *pbVar5) {
              if (bVar1 == 0) {
                iVar2 = iVar6 + (iVar6 >> 0x1f);
                if (iVar2 < iVar6) {
                  return 0xffffffff;
                }
                goto LAB_01045b4c;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar5]) break;
            pbVar4 = pbVar4 + 1;
            pbVar5 = pbVar5 + 1;
          } while( true );
        }
        if (iVar6 == 0) {
          pbVar4 = &DAT_01002ed9;
          pbVar5 = param_2;
          do {
            bVar1 = *pbVar4;
            if (bVar1 == *pbVar5) {
              if (bVar1 == 0) {
                iVar6 = 0;
                iVar2 = 0;
                goto LAB_01045b4c;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar5]) break;
            pbVar4 = pbVar4 + 1;
            pbVar5 = pbVar5 + 1;
          } while( true );
        }
        uVar7 = (ulong)(iVar6 - 1);
        puVar9 = puVar9 + -4;
        if (iVar6 < 1) {
          return 0xffffffff;
        }
      } while( true );
    }
  }
  return 0xffffffff;
}

