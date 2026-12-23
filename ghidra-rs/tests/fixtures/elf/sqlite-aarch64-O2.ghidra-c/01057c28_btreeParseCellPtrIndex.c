
void btreeParseCellPtrIndex(long param_1,long param_2,ulong *param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined2 uVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  ushort uVar11;
  byte *pbVar12;
  uint uVar13;
  long lVar14;
  
  pbVar12 = (byte *)(param_2 + (ulong)*(byte *)(param_1 + 10));
  uVar13 = (uint)*pbVar12;
  if ((char)*pbVar12 < '\0') {
    bVar7 = pbVar12[1];
    uVar1 = bVar7 & 0x7f;
    uVar5 = (uVar13 & 0x7f) << 7;
    uVar13 = uVar1 | uVar5;
    if ((char)bVar7 < '\0') {
      bVar8 = pbVar12[2];
      uVar2 = bVar8 & 0x7f;
      uVar13 = uVar2 | uVar13 << 7;
      if ((char)bVar8 < '\0') {
        bVar9 = pbVar12[3];
        uVar3 = bVar9 & 0x7f;
        uVar13 = uVar3 | uVar13 << 7;
        if ((char)bVar9 < '\0') {
          bVar10 = pbVar12[4];
          uVar4 = bVar10 & 0x7f;
          uVar13 = uVar4 | (uVar3 | (uVar2 | (uVar1 | uVar5 & 0x7ff) << 7) << 7) << 7;
          if ((char)bVar10 < '\0') {
            uVar1 = pbVar12[5] & 0x7f;
            uVar13 = uVar1 | (uVar4 | (uVar3 | (uVar2 | (bVar7 & 0xf) << 7) << 7) << 7) << 7;
            if ((char)pbVar12[5] < '\0') {
              uVar5 = pbVar12[6] & 0x7f;
              uVar13 = uVar5 | (uVar1 | (uVar4 | (uVar3 | (bVar8 & 0xf) << 7) << 7) << 7) << 7;
              if ((char)pbVar12[6] < '\0') {
                uVar2 = pbVar12[7] & 0x7f;
                uVar13 = uVar2 | (uVar5 | (uVar1 | (uVar4 | (bVar9 & 0xf) << 7) << 7) << 7) << 7;
                if ((char)pbVar12[7] < '\0') {
                  lVar14 = 8;
                  uVar13 = pbVar12[8] & 0x7f |
                           (uVar2 | (uVar5 | (uVar1 | (bVar10 & 0xf) << 7) << 7) << 7) << 7;
                }
                else {
                  lVar14 = 7;
                }
              }
              else {
                lVar14 = 6;
              }
            }
            else {
              lVar14 = 5;
            }
          }
          else {
            lVar14 = 4;
          }
        }
        else {
          lVar14 = 3;
        }
      }
      else {
        lVar14 = 2;
      }
    }
    else {
      lVar14 = 1;
    }
    pbVar12 = pbVar12 + lVar14;
  }
  uVar11 = *(ushort *)(param_1 + 0xe);
  *(uint *)(param_3 + 2) = uVar13;
  *param_3 = (ulong)uVar13;
  param_3[1] = (ulong)(pbVar12 + 1);
  if (uVar11 < uVar13) {
    btreeParseCellAdjustSizeForOverflow();
    return;
  }
  *(short *)((long)param_3 + 0x14) = (short)uVar13;
  uVar13 = uVar13 + ((int)(pbVar12 + 1) - (int)param_2);
  uVar6 = 4;
  if ((uVar13 & 0xfffc) != 0) {
    uVar6 = (short)uVar13;
  }
  *(undefined2 *)((long)param_3 + 0x16) = uVar6;
  return;
}

