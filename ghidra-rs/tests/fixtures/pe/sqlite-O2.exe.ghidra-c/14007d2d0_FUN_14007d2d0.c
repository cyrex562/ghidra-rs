
byte * FUN_14007d2d0(longlong *param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  byte *pbVar1;
  int iVar2;
  byte bVar3;
  byte *pbVar4;
  byte *pbVar5;
  uint *puVar6;
  byte *pbVar7;
  ulonglong uVar8;
  byte *pbVar9;
  byte bVar10;
  byte *pbVar11;
  longlong lVar12;
  longlong lVar13;
  bool bVar14;
  
  pbVar1 = *(byte **)(param_2 + 0x10);
  bVar10 = *pbVar1;
  if (bVar10 == 0xaf) {
    bVar10 = pbVar1[2];
  }
  pbVar11 = pbVar1;
  if (bVar10 != 0xb0) {
    uVar8 = 1;
    if (bVar10 != 0x89) goto LAB_14007d314;
    pbVar11 = *(byte **)(pbVar1 + 0x20);
  }
  uVar8 = (ulonglong)**(uint **)(pbVar11 + 0x20);
LAB_14007d314:
  if ((*(byte *)(param_2 + 5) & 8) == 0) {
    lVar13 = 0;
  }
  else {
    lVar13 = *(longlong *)(param_2 + 0x20);
  }
  iVar2 = (int)uVar8;
  if (*param_1 == 0) {
    pbVar4 = (byte *)FUN_140002c10((longlong)(iVar2 + 1));
  }
  else {
    pbVar4 = (byte *)FUN_14001cfd0(*param_1,(longlong)(iVar2 + 1));
  }
  if (pbVar4 != (byte *)0x0) {
    if (0 < iVar2) {
      lVar12 = 0;
      pbVar9 = pbVar4;
      do {
        bVar10 = *pbVar1;
        bVar3 = bVar10;
        if (bVar10 == 0xaf) {
          bVar3 = pbVar1[2];
        }
        pbVar7 = pbVar1;
        pbVar5 = pbVar1;
        if (bVar3 == 0xb0) {
LAB_14007d3bb:
          if (1 < **(int **)(pbVar7 + 0x20)) {
            if ((bVar10 == 0x89) || (pbVar1[2] == 0x89)) {
              pbVar5 = *(byte **)(pbVar1 + 0x20);
            }
            pbVar5 = *(byte **)(*(longlong *)(pbVar5 + 0x20) + 8 + lVar12);
          }
        }
        else {
          pbVar7 = (byte *)(ulonglong)bVar3;
          if (bVar3 == 0x89) {
            pbVar7 = *(byte **)(pbVar1 + 0x20);
            goto LAB_14007d3bb;
          }
        }
        puVar6 = FUN_14007bd30((char *)pbVar5,pbVar7,pbVar11,param_4);
        bVar10 = (byte)puVar6;
        if (lVar13 != 0) {
          puVar6 = FUN_14007bd30(*(char **)(*(longlong *)(lVar13 + 0x20) + 8 + lVar12),pbVar7,
                                 pbVar11,param_4);
          bVar3 = (byte)puVar6;
          if (((char)bVar10 < 'A') || ((char)bVar3 < 'A')) {
            if ((char)bVar3 < 'A') {
              bVar3 = bVar10;
            }
            bVar10 = bVar3 | 0x40;
          }
          else {
            bVar14 = 0x42 < bVar10;
            bVar10 = (0x42 < bVar3) * '\x02' | 0x41;
            if (bVar14) {
              bVar10 = 0x43;
            }
          }
        }
        *pbVar9 = bVar10;
        pbVar9 = pbVar9 + 1;
        lVar12 = lVar12 + 0x20;
      } while (uVar8 * 0x20 != lVar12);
    }
    pbVar4[iVar2] = 0;
  }
  return pbVar4;
}

