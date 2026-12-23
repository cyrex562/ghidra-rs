
uint cellSizePtr(long param_1,long param_2)

{
  ulong uVar1;
  byte *pbVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  char cVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  ushort uVar11;
  uint uVar12;
  uint uVar13;
  bool bVar14;
  int iVar15;
  uint uVar16;
  ulong uVar17;
  long lVar18;
  
  pbVar2 = (byte *)(param_2 + (ulong)*(byte *)(param_1 + 10));
  uVar16 = (uint)*pbVar2;
  if ((char)*pbVar2 < '\0') {
    bVar7 = pbVar2[1];
    uVar12 = bVar7 & 0x7f;
    uVar13 = (uVar16 & 0x7f) << 7;
    uVar16 = uVar12 | uVar13;
    if ((char)bVar7 < '\0') {
      bVar8 = pbVar2[2];
      uVar3 = bVar8 & 0x7f;
      uVar16 = uVar3 | uVar16 << 7;
      if ((char)bVar8 < '\0') {
        bVar9 = pbVar2[3];
        uVar4 = bVar9 & 0x7f;
        uVar16 = uVar4 | uVar16 << 7;
        if ((char)bVar9 < '\0') {
          bVar10 = pbVar2[4];
          uVar5 = bVar10 & 0x7f;
          uVar16 = uVar5 | (uVar4 | (uVar3 | (uVar12 | uVar13 & 0x7ff) << 7) << 7) << 7;
          if ((char)bVar10 < '\0') {
            uVar12 = pbVar2[5] & 0x7f;
            uVar16 = uVar12 | (uVar5 | (uVar4 | (uVar3 | (bVar7 & 0xf) << 7) << 7) << 7) << 7;
            if ((char)pbVar2[5] < '\0') {
              uVar13 = pbVar2[6] & 0x7f;
              uVar16 = uVar13 | (uVar12 | (uVar5 | (uVar4 | (bVar8 & 0xf) << 7) << 7) << 7) << 7;
              if ((char)pbVar2[6] < '\0') {
                uVar3 = pbVar2[7] & 0x7f;
                uVar16 = uVar3 | (uVar13 | (uVar12 | (uVar5 | (bVar9 & 0xf) << 7) << 7) << 7) << 7;
                if ((char)pbVar2[7] < '\0') {
                  lVar18 = 8;
                  uVar16 = pbVar2[8] & 0x7f |
                           (uVar3 | (uVar13 | (uVar12 | (bVar10 & 0xf) << 7) << 7) << 7) << 7;
                }
                else {
                  lVar18 = 7;
                }
              }
              else {
                lVar18 = 6;
              }
            }
            else {
              lVar18 = 5;
            }
          }
          else {
            lVar18 = 4;
          }
        }
        else {
          lVar18 = 3;
        }
      }
      else {
        lVar18 = 2;
      }
    }
    else {
      lVar18 = 1;
    }
    pbVar2 = pbVar2 + lVar18;
    cVar6 = *(char *)(param_1 + 1);
  }
  else {
    cVar6 = *(char *)(param_1 + 1);
  }
  if (cVar6 == '\0') {
    iVar15 = (int)pbVar2 + 1;
  }
  else {
    uVar17 = 1;
    do {
      uVar1 = uVar17 + 1;
      if (-1 < (char)pbVar2[uVar17]) break;
      bVar14 = uVar17 < 9;
      uVar17 = uVar1;
    } while (bVar14);
    iVar15 = (int)pbVar2 + (int)uVar1;
  }
  if (uVar16 <= *(ushort *)(param_1 + 0xe)) {
    uVar16 = uVar16 + (iVar15 - (int)param_2);
    if (uVar16 < 5) {
      uVar16 = 4;
    }
    return uVar16;
  }
  uVar11 = *(ushort *)(param_1 + 0x10);
  uVar16 = uVar16 - uVar11;
  uVar12 = *(int *)(*(long *)(param_1 + 0x48) + 0x38) - 4;
  uVar13 = 0;
  if (uVar12 != 0) {
    uVar13 = uVar16 / uVar12;
  }
  uVar16 = (uVar16 - uVar13 * uVar12) + (uint)uVar11;
  uVar12 = (uint)uVar11;
  if (uVar16 <= *(ushort *)(param_1 + 0xe)) {
    uVar12 = uVar16;
  }
  return (iVar15 - (int)param_2) + uVar12 + 4;
}

