
undefined8 minMaxQuery(long param_1,long param_2,long *param_3)

{
  byte bVar1;
  long lVar2;
  int *piVar3;
  byte *pbVar4;
  byte *pbVar5;
  byte *pbVar6;
  uint uVar7;
  undefined1 uVar8;
  undefined8 uVar9;
  
  piVar3 = *(int **)(param_2 + 0x20);
  if (piVar3 == (int *)0x0) {
    return 0;
  }
  if (((*piVar3 != 1) || ((*(byte *)(param_2 + 7) & 1) != 0)) ||
     ((*(byte *)(param_1 + 0x5e) & 1) != 0)) {
    return 0;
  }
  pbVar4 = *(byte **)(param_2 + 8);
  pbVar5 = &DAT_01002ece;
  pbVar6 = pbVar4;
  do {
    uVar7 = (uint)*pbVar6;
    if (uVar7 == *pbVar5) {
      if (uVar7 == 0) {
        pbVar6 = (byte *)(piVar3 + 2);
        while( true ) {
          pbVar6 = *(byte **)pbVar6;
          bVar1 = *pbVar6;
          if (1 < bVar1 - 0xac) break;
          pbVar6 = pbVar6 + 0x10;
        }
        if (bVar1 == 0xaf) {
          bVar1 = pbVar6[2];
        }
        uVar7 = (uint)bVar1;
        if (((uVar7 - 0x98 < 3) || (uVar7 == 0x74)) ||
           (((uVar7 == 0xa6 && (((pbVar6[6] >> 4 & 1) == 0 && (*(long *)(pbVar6 + 0x40) != 0)))) &&
            (((long)*(short *)(pbVar6 + 0x30) < 0 ||
             ((lVar2 = *(long *)(*(long *)(pbVar6 + 0x40) + 8), lVar2 == 0 ||
              ((*(byte *)(lVar2 + (long)*(short *)(pbVar6 + 0x30) * 0x10 + 8) & 0xf) != 0)))))))) {
          uVar8 = 0;
        }
        else {
          uVar8 = 2;
        }
        uVar9 = 1;
        goto LAB_010bfce0;
      }
    }
    else if (sqlite3UpperToLower[uVar7] != sqlite3UpperToLower[(uint)*pbVar5]) {
      pbVar6 = &DAT_010010bc;
      do {
        bVar1 = *pbVar4;
        if (bVar1 == *pbVar6) {
          if (bVar1 == 0) {
            uVar8 = 1;
            uVar9 = 2;
LAB_010bfce0:
            lVar2 = sqlite3ExprListDup(param_1,piVar3,0);
            *param_3 = lVar2;
            if (lVar2 != 0) {
              *(undefined1 *)(lVar2 + 0x18) = uVar8;
            }
            return uVar9;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar6]) {
          return 0;
        }
        pbVar4 = pbVar4 + 1;
        pbVar6 = pbVar6 + 1;
      } while( true );
    }
    pbVar6 = pbVar6 + 1;
    pbVar5 = pbVar5 + 1;
  } while( true );
}

