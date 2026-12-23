
void btreeParseCellPtr(long param_1,byte *param_2,ulong *param_3)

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
  int iVar12;
  uint uVar13;
  long lVar14;
  ulong uVar15;
  byte *pbVar16;
  
  iVar12 = (int)param_2;
  uVar13 = (uint)*param_2;
  if ((char)*param_2 < '\0') {
    bVar7 = param_2[1];
    uVar1 = bVar7 & 0x7f;
    uVar5 = (uVar13 & 0x7f) << 7;
    uVar13 = uVar1 | uVar5;
    if ((char)bVar7 < '\0') {
      bVar8 = param_2[2];
      uVar2 = bVar8 & 0x7f;
      uVar13 = uVar2 | uVar13 << 7;
      if ((char)bVar8 < '\0') {
        bVar9 = param_2[3];
        uVar3 = bVar9 & 0x7f;
        uVar13 = uVar3 | uVar13 << 7;
        if ((char)bVar9 < '\0') {
          bVar10 = param_2[4];
          uVar4 = bVar10 & 0x7f;
          uVar13 = uVar4 | (uVar3 | (uVar2 | (uVar1 | uVar5 & 0x7ff) << 7) << 7) << 7;
          if ((char)bVar10 < '\0') {
            uVar1 = param_2[5] & 0x7f;
            uVar13 = uVar1 | (uVar4 | (uVar3 | (uVar2 | (bVar7 & 0xf) << 7) << 7) << 7) << 7;
            if ((char)param_2[5] < '\0') {
              uVar5 = param_2[6] & 0x7f;
              uVar13 = uVar5 | (uVar1 | (uVar4 | (uVar3 | (bVar8 & 0xf) << 7) << 7) << 7) << 7;
              if ((char)param_2[6] < '\0') {
                uVar2 = param_2[7] & 0x7f;
                uVar13 = uVar2 | (uVar5 | (uVar1 | (uVar4 | (bVar9 & 0xf) << 7) << 7) << 7) << 7;
                if ((char)param_2[7] < '\0') {
                  lVar14 = 8;
                  uVar13 = param_2[8] & 0x7f |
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
    param_2 = param_2 + lVar14;
  }
  pbVar16 = param_2 + 1;
  uVar15 = (ulong)*pbVar16;
  if ((char)*pbVar16 < '\0') {
    uVar15 = (ulong)param_2[2] & 0x7f | (uVar15 & 0x7f) << 7;
    if ((char)param_2[2] < '\0') {
      uVar15 = (ulong)param_2[3] & 0x7f | uVar15 << 7;
      if ((char)param_2[3] < '\0') {
        uVar15 = (ulong)param_2[4] & 0x7f | uVar15 << 7;
        if ((char)param_2[4] < '\0') {
          uVar15 = (ulong)param_2[5] & 0x7f | uVar15 << 7;
          if ((char)param_2[5] < '\0') {
            uVar15 = (ulong)param_2[6] & 0x7f | uVar15 << 7;
            if ((char)param_2[6] < '\0') {
              uVar15 = (ulong)param_2[7] & 0x7f | uVar15 << 7;
              if ((char)param_2[7] < '\0') {
                uVar15 = (ulong)param_2[8] & 0x7f | uVar15 << 7;
                if ((char)param_2[8] < '\0') {
                  pbVar16 = param_2 + 9;
                  uVar15 = (ulong)*pbVar16 | uVar15 << 8;
                  goto LAB_01057b6c;
                }
                lVar14 = 8;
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
    pbVar16 = param_2 + lVar14;
  }
LAB_01057b6c:
  uVar11 = *(ushort *)(param_1 + 0xe);
  *(uint *)(param_3 + 2) = uVar13;
  *param_3 = uVar15;
  param_3[1] = (ulong)(pbVar16 + 1);
  if (uVar11 < uVar13) {
    btreeParseCellAdjustSizeForOverflow();
    return;
  }
  *(short *)((long)param_3 + 0x14) = (short)uVar13;
  uVar13 = uVar13 + ((int)(pbVar16 + 1) - iVar12);
  uVar6 = 4;
  if ((uVar13 & 0xfffc) != 0) {
    uVar6 = (short)uVar13;
  }
  *(undefined2 *)((long)param_3 + 0x16) = uVar6;
  return;
}

